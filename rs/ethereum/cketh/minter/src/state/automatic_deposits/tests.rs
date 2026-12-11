use super::{
    AutomaticDeposits, BASE_REGISTRATION_PRICE, DEPOSIT_ADDRESS_SCAN_WINDOW, DepositRequest,
    DepositStage, DepositStatusInfo, FREE_ACTIVE_DEPOSITS, MAX_ACTIVE_DEPOSITS,
    MAX_ASSETS_PER_ACCOUNT, REGISTRATION_PRICE_DOUBLING_INTERVAL, RegisterDepositError,
    SCAN_GAP_SECS, SECS_PER_BLOCK, ScanProgress, SweepEntry, SweepTarget, registration_price,
};
use crate::asset::Asset;
use crate::deposit_address::DepositAddress;
use crate::eth_rpc::Hash;
use crate::eth_rpc_client::responses::{TransactionReceipt, TransactionStatus};
use crate::lifecycle::EthereumNetwork;
use crate::numeric::{BlockNumber, Erc20Value, TransactionNonce};
use crate::state::event::{AutomaticDeposit, DepositAddressRegistration, DepositAddressRegistry};
use crate::state::transactions::{AuthorizedSweepItem, PipelineRequest, SweepId, SweepRequest};
use crate::test_fixtures::{
    deposit_address, deposits_with_enqueued_sweep, gas_fee_estimate, usdc, usdt,
};
use crate::timed_sized_map::{Entry, Timestamp};
use crate::tx::{
    SignableTransaction, Signed, SignedAuthorization, TransactionPrice, TransactionSignature,
};
use candid::Principal;
use ic_ethereum_types::Address;
use icrc_ledger_types::icrc1::account::Account;
use std::collections::BTreeMap;

#[test]
fn should_watch_a_pair_for_the_scan_window() {
    struct Case {
        name: &'static str,
        arms: Vec<(Timestamp, Account, Address)>,
        expected: Result<Entry<ScanProgress>, RegisterDepositError>,
        live_lookups: Vec<(Account, Address)>,
        expected_len: usize,
    }

    let cases = vec![
        Case {
            name: "arms a fresh pair for the scan window",
            arms: vec![(ts(1_000), account(0), usdc())],
            expected: Ok(entry(&account(0), ts(1_000 + window_nanos()))),
            live_lookups: vec![(account(0), usdc())],
            expected_len: 1,
        },
        Case {
            name: "returns the stored entry without re-arming on re-registration",
            arms: vec![(ts(0), account(0), usdc()), (ts(1_000), account(0), usdc())],
            expected: Ok(entry(&account(0), ts(window_nanos()))),
            live_lookups: vec![(account(0), usdc())],
            expected_len: 1,
        },
        Case {
            name: "treats missing and all-zero subaccount as the same account",
            arms: vec![
                (ts(0), account_with(None), usdc()),
                (ts(1_000), account_with(Some([0_u8; 32])), usdc()),
            ],
            expected: Ok(entry(&account_with(None), ts(window_nanos()))),
            live_lookups: vec![
                (account_with(None), usdc()),
                (account_with(Some([0_u8; 32])), usdc()),
            ],
            expected_len: 1,
        },
    ];

    for case in cases {
        let mut deposits = AutomaticDeposits::default();
        for (now, account, token) in &case.arms {
            let outcome = deposits.watch_deposit(
                *now,
                *account,
                Asset::Erc20(*token),
                deposit_address(account),
            );
            assert_eq!(outcome, case.expected, "case: {}", case.name);
        }

        assert_eq!(
            deposits.watchlist_snapshot().registrations.len(),
            case.expected_len,
            "case: {}",
            case.name
        );
        for (account, token) in &case.live_lookups {
            assert_eq!(
                deposits.get_entry(ts(0), &request(*account, *token)),
                case.expected.as_ref().ok(),
                "case: {}",
                case.name
            );
        }

        let expires_at = case
            .expected
            .as_ref()
            .expect("BUG: every case of this table arms a pair")
            .expires_at;
        assert_eq!(
            (
                deposits.armed_len(expires_at),
                deposits.longest_armed_age(expires_at)
            ),
            (case.expected_len, Some(DEPOSIT_ADDRESS_SCAN_WINDOW)),
            "case: {}",
            case.name
        );
        let past_the_window = ts(expires_at.as_nanos() + 1);
        assert_eq!(
            (
                deposits.armed_len(past_the_window),
                deposits.longest_armed_age(past_the_window)
            ),
            (0, None),
            "case: {}",
            case.name
        );
    }
}

#[test]
fn should_treat_the_same_account_with_different_tokens_as_distinct_pairs() {
    let mut deposits = AutomaticDeposits::default();
    let a = account(0);
    deposits
        .watch_deposit(ts(0), a, Asset::Erc20(usdc()), deposit_address(&a))
        .unwrap();
    deposits
        .watch_deposit(ts(0), a, Asset::Erc20(usdt()), deposit_address(&a))
        .unwrap();

    assert_eq!(deposits.watchlist_len(), 2);
    assert!(deposits.get_entry(ts(0), &request(a, usdc())).is_some());
    assert!(deposits.get_entry(ts(0), &request(a, usdt())).is_some());
    // Both pairs share the one deposit address derived for the account.
    assert_eq!(
        deposits
            .get_entry(ts(0), &request(a, usdc()))
            .unwrap()
            .value
            .address,
        deposits
            .get_entry(ts(0), &request(a, usdt()))
            .unwrap()
            .value
            .address,
    );
}

#[test]
fn should_count_eth_against_the_per_account_asset_cap() {
    let mut deposits = AutomaticDeposits::default();
    let a = account(0);
    deposits
        .watch_deposit(ts(0), a, Asset::Eth, deposit_address(&a))
        .unwrap();
    for i in 1..MAX_ASSETS_PER_ACCOUNT {
        deposits
            .watch_deposit(ts(0), a, Asset::Erc20(token(i as u8)), deposit_address(&a))
            .unwrap();
    }

    let rejected = deposits.watch_deposit(
        ts(0),
        a,
        Asset::Erc20(token(MAX_ASSETS_PER_ACCOUNT as u8)),
        deposit_address(&a),
    );
    assert_eq!(rejected, Err(RegisterDepositError::TooManyAssetsForAccount));

    assert!(
        deposits
            .watch_deposit(ts(0), a, Asset::Eth, deposit_address(&a))
            .is_ok(),
        "BUG: re-arming the already-armed ETH pair is idempotent, not a cap hit"
    );
}

#[test]
fn should_reject_more_than_the_per_account_token_cap() {
    let mut deposits = AutomaticDeposits::default();
    let a = account(0);
    for i in 0..MAX_ASSETS_PER_ACCOUNT {
        deposits
            .watch_deposit(ts(0), a, Asset::Erc20(token(i as u8)), deposit_address(&a))
            .unwrap();
    }

    // A further distinct token for the same account is rejected...
    let rejected = deposits.watch_deposit(
        ts(0),
        a,
        Asset::Erc20(token(MAX_ASSETS_PER_ACCOUNT as u8)),
        deposit_address(&a),
    );
    assert_eq!(rejected, Err(RegisterDepositError::TooManyAssetsForAccount));

    // ...but re-arming one of its already-armed tokens is idempotent, not a cap hit...
    assert!(
        deposits
            .watch_deposit(ts(0), a, Asset::Erc20(token(0)), deposit_address(&a))
            .is_ok()
    );

    // ...and the cap is per account: a different account can still arm a token.
    let b = account(1);
    deposits
        .watch_deposit(ts(0), b, Asset::Erc20(token(0)), deposit_address(&b))
        .unwrap();
    assert_eq!(deposits.watchlist_len(), MAX_ASSETS_PER_ACCOUNT + 1);
}

#[test]
fn should_reject_new_pair_when_watchlist_is_full() {
    let mut deposits = AutomaticDeposits::default();
    let capacity = MAX_ACTIVE_DEPOSITS.get();
    for i in 0..capacity {
        let account = account(i as u64);
        deposits
            .watch_deposit(
                ts(0),
                account,
                Asset::Erc20(usdc()),
                deposit_address(&account),
            )
            .unwrap();
    }

    let account = account(capacity as u64);
    let rejected = deposits.watch_deposit(
        ts(0),
        account,
        Asset::Erc20(usdc()),
        deposit_address(&account),
    );

    assert_eq!(rejected, Err(RegisterDepositError::TooManyActiveDeposits));
    assert_eq!(deposits.watchlist_snapshot().registrations.len(), capacity);
}

#[test]
fn should_price_registrations_by_watchlist_occupancy() {
    let free = FREE_ACTIVE_DEPOSITS;
    let interval = REGISTRATION_PRICE_DOUBLING_INTERVAL;
    let base = BASE_REGISTRATION_PRICE;
    for (armed, expected) in [
        (0, 0),
        (free - 1, 0),
        (free, base),
        (free + interval - 1, base),
        (free + interval, 2 * base),
        (free + 3 * interval, 8 * base),
        (MAX_ACTIVE_DEPOSITS.get() - 1, base << 13),
        (usize::MAX, u128::MAX),
    ] {
        assert_eq!(registration_price(armed), expected, "armed = {armed}");
    }
}

#[test]
fn should_price_only_pairs_still_armed() {
    let mut deposits = AutomaticDeposits::default();
    for i in 0..FREE_ACTIVE_DEPOSITS {
        let account = account(i as u64);
        deposits
            .watch_deposit(ts(0), account, Asset::Eth, deposit_address(&account))
            .unwrap();
    }
    assert_eq!(
        deposits.next_registration_price(ts(0)),
        BASE_REGISTRATION_PRICE
    );

    let expired = ts(window_nanos() + 1);
    assert_eq!(deposits.next_registration_price(expired), 0);
}

#[test]
fn should_rebuild_watchlist_exactly_from_snapshot() {
    let mut source = AutomaticDeposits::default();
    // account(0) and account(1) are armed in the same round, so they share an
    // expiry bucket; a faithful rebuild must preserve their order too.
    source
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();
    source
        .watch_deposit(
            ts(0),
            account(1),
            Asset::Erc20(usdc()),
            deposit_address(&account(1)),
        )
        .unwrap();
    source
        .watch_deposit(
            ts(10),
            account(2),
            Asset::Erc20(usdc()),
            deposit_address(&account(2)),
        )
        .unwrap();
    let registry = source.watchlist_snapshot();

    let mut restored = AutomaticDeposits::default();
    restored
        .watch_deposit(
            ts(5),
            account(9),
            Asset::Erc20(usdc()),
            deposit_address(&account(9)),
        )
        .unwrap();
    restored.rebuild_watchlist(&registry);

    assert_eq!(restored, source);
    assert_eq!(restored.watchlist_snapshot(), registry);
}

#[test]
fn should_restore_the_limits_recorded_in_the_snapshot() {
    let registry = DepositAddressRegistry {
        scan_window_nanos: 12_345,
        capacity: 3,
        registrations: vec![
            registration(account(0), usdc(), ts(50)),
            registration(account(1), usdc(), ts(100)),
        ],
    };
    let mut deposits = AutomaticDeposits::default();

    deposits.rebuild_watchlist(&registry);

    assert_eq!(deposits.watchlist_snapshot(), registry);
}

#[test]
fn should_snapshot_entries_in_time_index_order() {
    let mut deposits = AutomaticDeposits::default();
    // account(0) and account(2) share an expiry; within a bucket the snapshot
    // keeps insertion order, and buckets come in ascending-expiry order.
    deposits
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();
    deposits
        .watch_deposit(
            ts(10),
            account(1),
            Asset::Erc20(usdc()),
            deposit_address(&account(1)),
        )
        .unwrap();
    deposits
        .watch_deposit(
            ts(0),
            account(2),
            Asset::Erc20(usdc()),
            deposit_address(&account(2)),
        )
        .unwrap();

    let snapshot = deposits.watchlist_snapshot();

    assert_eq!(
        snapshot.registrations,
        vec![
            registration(account(0), usdc(), ts(window_nanos())),
            registration(account(2), usdc(), ts(window_nanos())),
            registration(account(1), usdc(), ts(10 + window_nanos())),
        ]
    );
}

mod scan_targets_iter {
    use super::{
        Asset, BlockNumber, SCAN_GAP_SECS, SECS_PER_BLOCK, account, deposit_address, deposits_from,
        scan_state, ts, usdc, window_nanos,
    };

    #[test]
    fn should_partition_due_targets_by_asset_kind() {
        let deposits = deposits_from(vec![
            scan_state(account(0), Asset::Eth, ts(window_nanos()), None, 0),
            scan_state(account(0), usdc(), ts(window_nanos()), None, 0),
        ]);

        let due = deposits.due_scan_targets(ts(0), BlockNumber::new(1_000));

        assert_eq!(
            due.eth
                .iter()
                .map(|t| (t.account(), t.address()))
                .collect::<Vec<_>>(),
            vec![(account(0), deposit_address(&account(0)))]
        );
        assert_eq!(
            due.erc20
                .iter()
                .map(|t| (t.account(), t.token(), t.address()))
                .collect::<Vec<_>>(),
            vec![(account(0), usdc(), deposit_address(&account(0)))]
        );
    }

    #[test]
    fn should_mark_never_scanned_pair_as_due() {
        let deposits = deposits_from(vec![scan_state(
            account(0),
            usdc(),
            ts(window_nanos()),
            None,
            0,
        )]);

        let due = deposits.due_scan_targets(ts(0), BlockNumber::new(1_000));

        assert!(due.eth.is_empty());
        assert_eq!(
            due.erc20
                .iter()
                .map(|t| (t.account(), t.token(), t.address()))
                .collect::<Vec<_>>(),
            vec![(account(0), usdc(), deposit_address(&account(0)))]
        );
    }

    #[test]
    fn should_mark_scanned_pair_due_only_after_the_current_gap() {
        // A scanned pair with scan_count N consults SCAN_GAP_SECS[N-1] (the first backoff scan,
        // scan_count 1, uses SCAN_GAP_SECS[0]).
        struct Case {
            scan_count: u32,
        }
        // scan_count 1 -> SCAN_GAP_SECS[0] = 30s; scan_count 3 -> SCAN_GAP_SECS[2] = 60s.
        let cases = vec![Case { scan_count: 1 }, Case { scan_count: 3 }];

        for case in cases {
            let last_scanned = BlockNumber::new(1_000);
            let deposits = deposits_from(vec![scan_state(
                account(0),
                usdc(),
                ts(window_nanos()),
                Some(last_scanned),
                case.scan_count,
            )]);
            let gap_secs = SCAN_GAP_SECS[(case.scan_count - 1) as usize];
            // First block count whose elapsed seconds (blocks * 12) reaches the gap.
            let gap_blocks = gap_secs.div_ceil(SECS_PER_BLOCK);

            let just_before = BlockNumber::new(1_000 + u128::from(gap_blocks) - 1);
            let at_boundary = BlockNumber::new(1_000 + u128::from(gap_blocks));

            assert!(
                deposits.due_scan_targets(ts(0), just_before).is_empty(),
                "scan_count {}: not due one block before the gap elapses",
                case.scan_count
            );
            assert_eq!(
                deposits
                    .due_scan_targets(ts(0), at_boundary)
                    .erc20
                    .iter()
                    .map(|t| (t.account(), t.address()))
                    .collect::<Vec<_>>(),
                vec![(account(0), deposit_address(&account(0)))],
                "scan_count {}: due exactly when the gap elapses",
                case.scan_count
            );
        }
    }

    #[test]
    fn should_never_yield_an_expired_entry() {
        let deposits = deposits_from(vec![scan_state(account(0), usdc(), ts(100), None, 0)]);

        assert!(
            deposits
                .due_scan_targets(ts(101), BlockNumber::new(1_000_000))
                .is_empty()
        );
        assert_eq!(deposits.armed_len(ts(101)), 0);
    }

    #[test]
    fn should_not_yield_pair_past_the_schedule_end() {
        // scan_count N consults SCAN_GAP_SECS[N-1], so the schedule is exhausted once N exceeds the
        // number of gaps (index N-1 falls outside SCAN_GAP_SECS).
        let deposits = deposits_from(vec![scan_state(
            account(0),
            usdc(),
            ts(window_nanos()),
            Some(BlockNumber::new(1)),
            SCAN_GAP_SECS.len() as u32 + 1,
        )]);

        assert!(
            deposits
                .due_scan_targets(ts(0), BlockNumber::new(u128::MAX))
                .is_empty()
        );
    }
}

#[test]
fn scan_gap_secs_invariants_hold() {
    assert!(!SCAN_GAP_SECS.is_empty());
    // Burst then ramp then hourly tail.
    assert_eq!(
        &SCAN_GAP_SECS[..10],
        &[30, 30, 60, 120, 120, 240, 300, 300, 300, 300]
    );
    assert!(SCAN_GAP_SECS[10..].iter().all(|&gap| gap == 3600));

    let cumulative: u64 = SCAN_GAP_SECS.iter().sum();
    assert!(
        cumulative <= DEPOSIT_ADDRESS_SCAN_WINDOW.as_secs(),
        "the full schedule must fit within the 24h scan window"
    );
}

#[test]
fn should_reproduce_equal_watchlist_across_snapshot_round_trip() {
    let mut deposits = AutomaticDeposits::default();
    deposits
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();
    deposits
        .watch_deposit(
            ts(10),
            account(1),
            Asset::Erc20(usdc()),
            deposit_address(&account(1)),
        )
        .unwrap();
    deposits
        .watch_deposit(
            ts(20),
            account(2),
            Asset::Erc20(usdc()),
            deposit_address(&account(2)),
        )
        .unwrap();
    deposits.record_scan(ts(30), &request(account(1), usdc()), BlockNumber::new(500));

    let registry = deposits.watchlist_snapshot();
    assert_eq!(registry.registrations.len(), 3);

    let mut restored = AutomaticDeposits::default();
    restored.rebuild_watchlist(&registry);

    assert_eq!(restored, deposits);
    assert_eq!(restored.watchlist_snapshot(), registry);
}

#[test]
fn snapshot_does_not_carry_the_sweep_queue() {
    // The sweep queue is event-sourced (via AutomaticDepositReceived), not part of the watchlist
    // snapshot, so rebuild() from a snapshot must NOT resurrect it.
    let mut deposits = AutomaticDeposits::default();
    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(0),
        usdc(),
        10,
        BlockNumber::new(900),
        3,
    ));
    assert_eq!(deposits.sweep_len(), 1);

    let registry = deposits.watchlist_snapshot();
    assert!(registry.registrations.is_empty());

    let mut restored = AutomaticDeposits::default();
    restored.rebuild_watchlist(&registry);
    assert_eq!(restored.sweep_len(), 0);
}

fn deposits_from(states: Vec<DepositAddressRegistration>) -> AutomaticDeposits {
    let mut deposits = AutomaticDeposits::default();
    deposits.rebuild_watchlist(&DepositAddressRegistry {
        scan_window_nanos: window_nanos(),
        capacity: MAX_ACTIVE_DEPOSITS.get() as u64,
        registrations: states,
    });
    deposits
}

fn scan_state(
    account: Account,
    asset: impl Into<Asset>,
    expires_at: Timestamp,
    last_scanned_block: Option<BlockNumber>,
    scan_count: u32,
) -> DepositAddressRegistration {
    DepositAddressRegistration {
        owner: account.owner,
        subaccount: account.subaccount,
        asset: asset.into(),
        address: deposit_address(&account),
        expires_at_nanos: expires_at,
        last_scanned_block,
        scan_count,
    }
}

#[test]
fn record_scan_advances_the_schedule() {
    let mut deposits = AutomaticDeposits::default();
    deposits
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();
    // Never scanned -> due immediately.
    assert_eq!(
        deposits
            .due_scan_targets(ts(0), BlockNumber::new(1_000))
            .erc20
            .len(),
        1
    );

    deposits.record_scan(ts(0), &request(account(0), usdc()), BlockNumber::new(1_000));

    // The scan bookkeeping is advanced, and survives into the snapshot.
    let snapshot = deposits.watchlist_snapshot();
    assert_eq!(
        snapshot.registrations[0].last_scanned_block,
        Some(BlockNumber::new(1_000))
    );
    assert_eq!(snapshot.registrations[0].scan_count, 1);

    // Not due at the just-scanned block; due again well after the next gap.
    assert!(
        deposits
            .due_scan_targets(ts(0), BlockNumber::new(1_000))
            .is_empty()
    );
    assert_eq!(
        deposits
            .due_scan_targets(ts(0), BlockNumber::new(2_000))
            .erc20
            .len(),
        1
    );
}

#[test]
fn record_scan_is_a_noop_for_an_expired_pair() {
    let mut deposits = AutomaticDeposits::default();
    deposits
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();

    // Past the scan window the entry is no longer live; record_scan must not touch it.
    deposits.record_scan(
        ts(window_nanos() + 1),
        &request(account(0), usdc()),
        BlockNumber::new(1_000),
    );

    let snapshot = deposits.watchlist_snapshot();
    assert_eq!(snapshot.registrations[0].last_scanned_block, None);
    assert_eq!(snapshot.registrations[0].scan_count, 0);
}

#[test]
fn record_automatic_deposit_received_removes_the_pair_and_queues_it() {
    let mut deposits = AutomaticDeposits::default();
    deposits
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();
    assert_eq!(deposits.balance_scan_candidates(), 0);

    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(0),
        usdc(),
        10,
        BlockNumber::new(900),
        3,
    ));

    // The watchlist entry is gone (removed by the move).
    assert_eq!(
        deposits.get_entry(ts(0), &request(account(0), usdc())),
        None
    );
    assert_eq!(deposits.watchlist_len(), 0);
    assert_eq!(deposits.balance_scan_candidates(), 1);

    // One sweep entry for the pair, carrying the deposit address, finding block, scan_count, and
    // the scanned balance.
    assert_eq!(deposits.sweep_len(), 1);
    assert_eq!(
        deposits.sweep.get(&request(account(0), usdc())),
        Some(&sweep_entry(
            deposit_address(&account(0)),
            BlockNumber::new(900),
            3,
            10
        ))
    );
}

#[test]
fn funding_one_token_leaves_the_account_other_tokens_armed() {
    let mut deposits = AutomaticDeposits::default();
    let a = account(0);
    deposits
        .watch_deposit(ts(0), a, Asset::Erc20(usdc()), deposit_address(&a))
        .unwrap();
    deposits
        .watch_deposit(ts(0), a, Asset::Erc20(usdt()), deposit_address(&a))
        .unwrap();

    deposits.record_automatic_deposit_received(&automatic_deposit(
        a,
        usdc(),
        10,
        BlockNumber::new(900),
        3,
    ));

    // Only the funded token left the watchlist; its sibling keeps scanning.
    assert_eq!(deposits.get_entry(ts(0), &request(a, usdc())), None);
    assert!(deposits.get_entry(ts(0), &request(a, usdt())).is_some());
    assert_eq!(deposits.watchlist_len(), 1);
    assert_eq!(deposits.sweep_len(), 1);
}

#[test]
#[should_panic(expected = "it already has funds queued for sweeping")]
fn watch_deposit_traps_on_a_pair_awaiting_sweep() {
    let mut deposits = AutomaticDeposits::default();
    deposits
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();
    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(0),
        usdc(),
        10,
        BlockNumber::new(900),
        3,
    ));
    assert_eq!(deposits.watchlist_len(), 0);
    assert_eq!(deposits.sweep_len(), 1);

    let _ = deposits.watch_deposit(
        ts(0),
        account(0),
        Asset::Erc20(usdc()),
        deposit_address(&account(0)),
    );
}

#[test]
#[should_panic(expected = "sweep queue already has an entry")]
fn record_automatic_deposit_received_traps_on_a_duplicate_pair() {
    let mut deposits = AutomaticDeposits::default();
    let deposit = automatic_deposit(account(0), usdc(), 10, BlockNumber::new(900), 3);
    deposits.record_automatic_deposit_received(&deposit);
    // Recording the same (account, token) twice means the same funds were queued twice.
    deposits.record_automatic_deposit_received(&deposit);
}

#[test]
fn record_automatic_deposit_received_inserts_unconditionally_without_a_watchlist_entry() {
    // No watchlist entry for account(0): apply still queues the move. This is exactly how event
    // replay reconstructs the queue, since the watchlist is empty until the final snapshot event.
    let mut deposits = AutomaticDeposits::default();

    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(0),
        usdc(),
        10,
        BlockNumber::new(900),
        3,
    ));

    assert_eq!(deposits.watchlist_len(), 0);
    assert_eq!(deposits.sweep_len(), 1);
    assert_eq!(
        deposits.sweep.get(&request(account(0), usdc())),
        Some(&sweep_entry(
            deposit_address(&account(0)),
            BlockNumber::new(900),
            3,
            10
        ))
    );
}

#[test]
fn deposit_status_reports_none_scanning_then_awaiting_sweep() {
    let mut deposits = AutomaticDeposits::default();

    // Unknown pair: neither armed nor funded.
    assert_eq!(
        deposits.deposit_status(ts(0), &request(account(0), usdc())),
        None
    );

    // Armed but not yet funded: Scanning until the window closes.
    deposits
        .watch_deposit(
            ts(0),
            account(0),
            Asset::Erc20(usdc()),
            deposit_address(&account(0)),
        )
        .unwrap();
    assert_eq!(
        deposits.deposit_status(ts(0), &request(account(0), usdc())),
        Some(DepositStatusInfo {
            address: deposit_address(&account(0)),
            stage: DepositStage::Scanning {
                valid_until: ts(window_nanos()),
                last_scanned_block: None,
                scan_count: 0,
            },
        })
    );

    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(0),
        usdc(),
        10,
        BlockNumber::new(900),
        3,
    ));
    // A different pair's move must not leak into this pair's status.
    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(1),
        usdc(),
        30,
        BlockNumber::new(901),
        4,
    ));

    // Once funds are detected, AwaitingSweep takes precedence over Scanning, carrying the balance
    // and finding block for that one token.
    assert_eq!(
        deposits.deposit_status(ts(0), &request(account(0), usdc())),
        Some(DepositStatusInfo {
            address: deposit_address(&account(0)),
            stage: DepositStage::AwaitingSweep {
                scanned_balance: Erc20Value::new(10),
                detected_at_block: BlockNumber::new(900),
            },
        })
    );
    // A different token at the same account is still unknown.
    assert_eq!(
        deposits.deposit_status(ts(0), &request(account(0), usdt())),
        None
    );
    assert_eq!(
        deposits.deposit_status(ts(0), &request(account(2), usdc())),
        None
    );
}

fn ts(nanos: u64) -> Timestamp {
    Timestamp::from_nanos(nanos)
}

fn token(byte: u8) -> Address {
    Address::new([byte; 20])
}

fn request(account: Account, token: Address) -> DepositRequest {
    DepositRequest::new(account, Asset::Erc20(token))
}

fn automatic_deposit(
    account: Account,
    asset: impl Into<Asset>,
    scanned_balance: u128,
    last_scanned_block: BlockNumber,
    scan_count: u32,
) -> AutomaticDeposit {
    AutomaticDeposit {
        owner: account.owner,
        subaccount: account.subaccount,
        address: deposit_address(&account),
        asset: asset.into(),
        last_scanned_block,
        scan_count,
        scanned_balance: Erc20Value::new(scanned_balance),
    }
}

#[test]
fn should_batch_eth_entries_alongside_tokens() {
    let mut deposits = AutomaticDeposits::default();
    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(0),
        Asset::Eth,
        10,
        BlockNumber::new(900),
        3,
    ));
    deposits.record_automatic_deposit_received(&automatic_deposit(
        account(1),
        usdc(),
        10,
        BlockNumber::new(900),
        3,
    ));

    let batches = deposits.requests_batch(10);

    assert_eq!(batches.len(), 2);
    assert_eq!(accounts_in(&batches, Asset::Eth), vec![account(0)]);
    assert_eq!(accounts_in(&batches, usdc()), vec![account(1)]);
}

#[test]
fn should_cap_each_asset_batch_at_the_requested_size() {
    let mut entries: Vec<(Account, Asset)> =
        (0..11).map(|index| (account(index), Asset::Eth)).collect();
    entries.push((account(11), Asset::Erc20(usdc())));
    let deposits = queued(&entries);

    let batches = deposits.requests_batch(10);

    assert_eq!(
        accounts_in(&batches, Asset::Eth),
        (0..10).map(account).collect::<Vec<_>>()
    );
    assert_eq!(accounts_in(&batches, usdc()), vec![account(11)]);
}

#[test]
fn should_batch_queued_deposits_by_token() {
    let deposits = queued(&[
        (account(0), usdc()),
        (account(1), usdc()),
        (account(2), usdt()),
    ]);

    let batches = deposits.requests_batch(10);

    assert_eq!(
        batches.keys().copied().collect::<Vec<_>>(),
        vec![Asset::Erc20(usdc()), Asset::Erc20(usdt())]
    );
    assert_eq!(accounts_in(&batches, usdc()), vec![account(0), account(1)]);
    assert_eq!(accounts_in(&batches, usdt()), vec![account(2)]);

    // Nothing has taken them, so batching again offers the same deposits.
    let again = deposits.requests_batch(10);
    assert_eq!(accounts_in(&again, usdc()), vec![account(0), account(1)]);
    assert_eq!(accounts_in(&again, usdt()), vec![account(2)]);
}

#[test]
fn should_stop_offering_a_deposit_a_sweep_has_taken() {
    for asset in sweepable_assets() {
        let mut deposits = queued(&[(account(0), asset), (account(1), asset)]);

        deposits.record_sweep_scheduled(SweepId(7), asset, [account(0)]);

        let batches = deposits.requests_batch(10);
        assert_eq!(accounts_in(&batches, asset), vec![account(1)]);

        // The taken deposit is still queued: only a settled sweep removes it.
        assert_eq!(deposits.sweep_len(), 2);
    }
}

#[test]
fn should_offer_nothing_once_every_deposit_is_taken() {
    let mut deposits = queued(&[(account(0), Asset::Eth), (account(1), Asset::Erc20(usdt()))]);

    deposits.record_sweep_scheduled(SweepId(1), Asset::Eth, [account(0)]);
    deposits.record_sweep_scheduled(SweepId(2), Asset::Erc20(usdt()), [account(1)]);

    assert!(deposits.requests_batch(10).is_empty());
    assert_eq!(deposits.sweep_len(), 2);
}

#[test]
#[should_panic(expected = "was already taken by another sweep")]
fn should_refuse_to_hand_the_same_erc20_deposit_to_two_sweeps() {
    hand_a_deposit_to_two_sweeps(Asset::Erc20(usdc()));
}

#[test]
#[should_panic(expected = "was already taken by another sweep")]
fn should_refuse_to_hand_the_same_eth_deposit_to_two_sweeps() {
    hand_a_deposit_to_two_sweeps(Asset::Eth);
}

fn hand_a_deposit_to_two_sweeps(asset: Asset) {
    let mut deposits = queued(&[(account(0), asset)]);

    deposits.record_sweep_scheduled(SweepId(1), asset, [account(0)]);
    deposits.record_sweep_scheduled(SweepId(2), asset, [account(0)]);
}

#[test]
#[should_panic(expected = "is not queued for sweeping")]
fn should_refuse_to_schedule_a_deposit_that_is_not_queued() {
    let mut deposits = queued(&[(account(0), usdc())]);

    deposits.record_sweep_scheduled(SweepId(1), Asset::Erc20(usdt()), [account(0)]);
}

#[tokio::test]
async fn should_release_a_deposit_once_its_sweep_succeeds() {
    for asset in sweepable_assets() {
        let (mut deposits, request) = deposits_with_enqueued_sweep(&[(account(0), asset)]).await;
        queue(&mut deposits, &[(account(1), asset)]);

        finalize_sweep(&mut deposits, request, TransactionStatus::Success);

        // The swept pair is gone from the queue; the pair queued after the sweep was decided is
        // still offered.
        assert_eq!(deposits.sweep_len(), 1);
        assert_eq!(
            accounts_in(&deposits.requests_batch(10), asset),
            vec![account(1)]
        );
    }
}

#[tokio::test]
async fn should_drop_every_deposit_of_a_sweep_once_it_fails() {
    for asset in sweepable_assets() {
        let (mut deposits, request) =
            deposits_with_enqueued_sweep(&[(account(0), asset), (account(1), asset)]).await;

        finalize_sweep(&mut deposits, request, TransactionStatus::Failure);

        // A reverted sweep moved nothing, but the minter does not retry: every pair the sweep named
        // leaves the queue, not only the one that made it revert, and each has to be armed afresh.
        assert_eq!(deposits.sweep_len(), 0);
        assert!(deposits.requests_batch(10).is_empty());
    }
}

#[tokio::test]
async fn should_release_every_account_a_sweep_held() {
    for asset in sweepable_assets() {
        let (mut deposits, request) =
            deposits_with_enqueued_sweep(&[(account(0), asset), (account(1), asset)]).await;

        finalize_sweep(&mut deposits, request, TransactionStatus::Success);

        assert_eq!(deposits.sweep_len(), 0);
    }
}

/// The mismatch this test finalizes cannot come out of `create_pending_sweeper_requests`, which
/// schedules exactly the deposits its request names. Hence the request the production code built
/// for both accounts is replayed against a queue that never held the second one.
#[tokio::test]
#[should_panic(expected = "is not queued for sweeping")]
async fn should_refuse_to_finalize_a_sweep_whose_deposit_left_the_queue() {
    let (_, request) =
        deposits_with_enqueued_sweep(&[(account(0), usdc()), (account(1), usdc())]).await;
    let mut deposits = queued(&[(account(0), usdc())]);
    deposits.record_sweep_scheduled(SweepId(0), Asset::Erc20(usdc()), [account(0)]);
    deposits.record_sweep_request(request.clone());

    finalize_sweep(&mut deposits, request, TransactionStatus::Success);
}

#[tokio::test]
async fn should_advance_the_delegation_nonce_when_a_finalized_sweep_applied_its_authorization() {
    for status in [TransactionStatus::Success, TransactionStatus::Failure] {
        let (mut deposits, request) = deposits_with_enqueued_sweep(&[(account(0), usdc())]).await;
        let decided_at = request.created_at;
        assert_eq!(
            deposits.delegation_nonce(&deposit_address(&account(0))),
            TransactionNonce::ZERO
        );
        assert_eq!(deposits.oldest_unfinalized_sweep(), Some(decided_at));

        finalize_sweep(&mut deposits, request, status);

        assert_eq!(
            deposits.delegation_nonce(&deposit_address(&account(0))),
            TransactionNonce::ONE,
            "an authorization applies before the call it rides with, so the sweep spends its address' \
             nonce whichever way the call went"
        );
        assert_eq!(deposits.delegation_nonces_len(), 1);
        assert_eq!(deposits.oldest_unfinalized_sweep(), None);
        assert_eq!(
            (deposits.successful_sweeps(), deposits.failed_sweeps()),
            match status {
                TransactionStatus::Success => (1, 0),
                TransactionStatus::Failure => (0, 1),
            }
        );
    }
}

#[tokio::test]
#[should_panic(expected = "ahead of the nonce")]
async fn should_refuse_an_authorization_ahead_of_the_tracked_nonce() {
    let (_, request) = deposits_with_enqueued_sweep(&[(account(0), usdc())]).await;
    let ahead = SweepRequest {
        items: request
            .items
            .iter()
            .map(|item| AuthorizedSweepItem {
                authorization: item.authorization.clone().map(|authorization| {
                    SignedAuthorization {
                        nonce: TransactionNonce::ONE,
                        ..authorization
                    }
                }),
                ..item.clone()
            })
            .collect(),
        ..request
    };
    let mut deposits = AutomaticDeposits::default();
    hand_to_sweep(&mut deposits, &ahead);

    finalize_sweep(&mut deposits, ahead, TransactionStatus::Success);
}

#[tokio::test]
async fn should_not_advance_the_delegation_nonce_for_an_item_without_an_authorization() {
    let (_, request) = deposits_with_enqueued_sweep(&[(account(0), usdc())]).await;
    let without_authorization = SweepRequest {
        items: request
            .items
            .iter()
            .map(|item| AuthorizedSweepItem {
                authorization: None,
                ..item.clone()
            })
            .collect(),
        ..request
    };
    let mut deposits = AutomaticDeposits::default();
    hand_to_sweep(&mut deposits, &without_authorization);

    finalize_sweep(
        &mut deposits,
        without_authorization,
        TransactionStatus::Success,
    );

    assert_eq!(
        deposits.delegation_nonce(&deposit_address(&account(0))),
        TransactionNonce::ZERO,
        "a sweep carrying no authorization delegates nothing, so it spends no nonce"
    );
    assert_eq!(deposits.delegation_nonces_len(), 0);
}

#[tokio::test]
async fn should_advance_the_delegation_nonce_once_for_two_sweeps_carrying_the_same_authorization() {
    for order in [[0, 1], [1, 0]] {
        let (mut deposits, erc20_sweep) =
            deposits_with_enqueued_sweep(&[(account(0), usdc())]).await;
        let eth_sweep = SweepRequest {
            id: SweepId(1),
            asset: Asset::Eth,
            ..erc20_sweep.clone()
        };
        hand_to_sweep(&mut deposits, &eth_sweep);
        let sweeps = [erc20_sweep, eth_sweep];

        for index in order {
            finalize_sweep(
                &mut deposits,
                sweeps[index].clone(),
                TransactionStatus::Success,
            );
        }

        assert_eq!(
            deposits.delegation_nonce(&deposit_address(&account(0))),
            TransactionNonce::ONE,
            "only one of two authorizations signed for the same nonce can apply, in whichever order the \
             sweeps carrying them land"
        );
    }
}

#[tokio::test]
async fn should_count_the_sweeps_at_each_stage_of_the_sweeper_pipeline() {
    /// The counts the backlog metrics read, in the order `(queued, unsent, sent, transactions)`.
    fn counts(deposits: &AutomaticDeposits) -> (usize, usize, usize, usize) {
        (
            deposits.queued_sweep_requests_len(),
            deposits.created_sweep_tx_excluding_resubmissions_len(),
            deposits.sent_sweep_tx_nonces_len(),
            deposits.sent_sweep_tx_transactions_len(),
        )
    }

    let (mut deposits, request) = deposits_with_enqueued_sweep(&[(account(0), usdc())]).await;
    let id = request.id;
    assert_eq!(counts(&deposits), (1, 0, 0, 0));

    let transaction = request
        .create_transaction(
            deposits.next_sweeper_transaction_nonce(),
            gas_fee_estimate(),
            request.gas_limit(),
            EthereumNetwork::Sepolia,
        )
        .expect("BUG: the fixture prices the request with the estimate it creates with");
    deposits.record_created_sweep_transaction(id, transaction.clone());
    assert_eq!(counts(&deposits), (0, 1, 0, 0));

    let signed = Signed::from((transaction, dummy_signature()));
    deposits.record_signed_sweep_transaction(signed.clone());
    assert_eq!(counts(&deposits), (0, 0, 1, 1));

    let bumped = signed.transaction().with_price_and_amount(
        TransactionPrice {
            max_priority_fee_per_gas: signed
                .transaction()
                .max_priority_fee_per_gas()
                .checked_mul(2_u8)
                .expect("BUG: the fixture priority fee doubles without overflowing"),
            ..signed.transaction().transaction_price()
        },
        *signed.transaction().amount(),
    );
    deposits.record_resubmit_sweep_transaction(bumped.clone());
    assert_eq!(
        counts(&deposits),
        (0, 0, 1, 1),
        "the sweep holds a created transaction again, but its first attempt is already out"
    );
    let resubmitted = Signed::from((bumped, dummy_signature()));
    deposits.record_signed_sweep_transaction(resubmitted.clone());
    assert_ne!(resubmitted.hash(), signed.hash());
    assert_eq!(
        counts(&deposits),
        (0, 0, 1, 2),
        "the fee bump is a second transaction for the one sweep, not a second sweep"
    );

    let receipt = TransactionReceipt {
        block_hash: Hash([0x11; 32]),
        block_number: BlockNumber::new(4_190_269),
        effective_gas_price: resubmitted.transaction().max_fee_per_gas(),
        gas_used: resubmitted.transaction().gas_limit(),
        status: TransactionStatus::Success,
        transaction_hash: resubmitted.hash(),
    };
    deposits.record_finalized_sweep_transaction(id, &receipt);
    assert_eq!(counts(&deposits), (0, 0, 0, 0));
}

fn dummy_signature() -> TransactionSignature {
    TransactionSignature {
        signature_y_parity: false,
        r: Default::default(),
        s: Default::default(),
    }
}

/// Queues the deposits `request` names and hands them to it, as an enqueue does, so that the sweep
/// can be driven to a receipt.
fn hand_to_sweep(deposits: &mut AutomaticDeposits, request: &SweepRequest) {
    let accounts: Vec<_> = request.items.iter().map(|item| item.item.account).collect();
    let pairs: Vec<_> = accounts
        .iter()
        .map(|account| (*account, request.asset))
        .collect();
    queue(deposits, &pairs);
    deposits.record_sweep_request(request.clone());
    deposits.record_sweep_scheduled(request.id, request.asset, accounts);
}

/// Drives the already-recorded `request` through the sweeper pipeline to a receipt of `status`.
fn finalize_sweep(
    deposits: &mut AutomaticDeposits,
    request: SweepRequest,
    status: TransactionStatus,
) {
    let id = request.id;
    let transaction = request
        .create_transaction(
            deposits.next_sweeper_transaction_nonce(),
            gas_fee_estimate(),
            request.gas_limit(),
            EthereumNetwork::Sepolia,
        )
        .expect("BUG: the fixture prices the request with the estimate it creates with");
    deposits.record_created_sweep_transaction(id, transaction.clone());
    let signed = Signed::from((
        transaction,
        TransactionSignature {
            signature_y_parity: false,
            r: Default::default(),
            s: Default::default(),
        },
    ));
    let receipt = TransactionReceipt {
        block_hash: Hash([0x11; 32]),
        block_number: BlockNumber::new(4_190_269),
        effective_gas_price: signed.transaction().max_fee_per_gas(),
        gas_used: signed.transaction().gas_limit(),
        status,
        transaction_hash: signed.hash(),
    };
    deposits.record_signed_sweep_transaction(signed);
    deposits.record_finalized_sweep_transaction(id, &receipt);
}

/// An [`AutomaticDeposits`] whose sweep queue holds exactly these funded pairs.
fn queued<A: Into<Asset> + Copy>(pairs: &[(Account, A)]) -> AutomaticDeposits {
    let mut deposits = AutomaticDeposits::default();
    queue(&mut deposits, pairs);
    assert_eq!(deposits.sweep_len(), pairs.len());
    deposits
}

fn queue<A: Into<Asset> + Copy>(deposits: &mut AutomaticDeposits, pairs: &[(Account, A)]) {
    for (account, asset) in pairs {
        let asset: Asset = (*asset).into();
        deposits
            .watch_deposit(ts(0), *account, asset, deposit_address(account))
            .unwrap();
        deposits.record_automatic_deposit_received(&automatic_deposit(
            *account,
            asset,
            10,
            BlockNumber::new(900),
            3,
        ));
    }
}

/// One asset of each kind the sweep queue batches, so a lifecycle test covers both.
fn sweepable_assets() -> [Asset; 2] {
    [Asset::Eth, Asset::Erc20(usdc())]
}

fn accounts_in(
    batches: &BTreeMap<Asset, Vec<SweepTarget>>,
    asset: impl Into<Asset>,
) -> Vec<Account> {
    batches
        .get(&asset.into())
        .map(|targets| targets.iter().map(|target| target.account()).collect())
        .unwrap_or_default()
}

fn sweep_entry(
    address: DepositAddress,
    last_scanned_block: BlockNumber,
    scan_count: u32,
    scanned_balance: u128,
) -> SweepEntry {
    SweepEntry {
        address,
        last_scanned_block,
        scan_count,
        scanned_balance: Erc20Value::new(scanned_balance),
        swept_by: None,
    }
}

fn window_nanos() -> u64 {
    DEPOSIT_ADDRESS_SCAN_WINDOW.as_nanos() as u64
}

fn account(index: u64) -> Account {
    let mut subaccount = [0_u8; 32];
    subaccount[..8].copy_from_slice(&index.to_be_bytes());
    account_with(Some(subaccount))
}

fn account_with(subaccount: Option<[u8; 32]>) -> Account {
    Account {
        owner: owner(),
        subaccount,
    }
}

fn owner() -> Principal {
    Principal::from_text("2chl6-4hpzw-vqaaa-aaaaa-c").unwrap()
}

fn entry(account: &Account, expires_at: Timestamp) -> Entry<ScanProgress> {
    Entry {
        value: ScanProgress::from(deposit_address(account)),
        expires_at,
    }
}

/// The deposit address is a deterministic function of the account, so a given
/// account always maps to the same address (mirroring the production key
/// derivation).
fn registration(
    account: Account,
    token: Address,
    expires_at: Timestamp,
) -> DepositAddressRegistration {
    DepositAddressRegistration {
        owner: account.owner,
        subaccount: account.subaccount,
        asset: Asset::Erc20(token),
        address: deposit_address(&account),
        expires_at_nanos: expires_at,
        last_scanned_block: None,
        scan_count: 0,
    }
}
