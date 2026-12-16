use crate::dashboard::DashboardPaginationParameters;
use candid::Nat;
use dashboard::DashboardTemplate;
use ic_canister_log::log;
use ic_cdk::{init, post_upgrade, pre_upgrade, query, update};
use ic_cketh_minter::address::{AddressValidationError, validate_address_as_destination};
use ic_cketh_minter::asset::Asset;
use ic_cketh_minter::balance_scan::{balance_scan, min_deposit};
use ic_cketh_minter::deposit::{refresh_latest_block_height, scrape_logs};
use ic_cketh_minter::endpoints::ckerc20::{
    RetrieveErc20Request, WithdrawErc20Arg, WithdrawErc20Error,
};
use ic_cketh_minter::endpoints::events::{
    Event as CandidEvent, EventSource as CandidEventSource, GetEventsArg, GetEventsResult,
};
use ic_cketh_minter::endpoints::{
    AddCkErc20Token, DecodeLedgerMemoArgs, DecodeLedgerMemoResult, DepositErc20Arg,
    DepositErc20Error, DepositErc20Response, DepositEthArg, DepositEthError, DepositEthResponse,
    DepositMode, Eip1559TransactionPrice, Eip1559TransactionPriceArg, Erc20Balance,
    Erc20MinimumDeposit, GasFeeEstimate, MinterInfo, RetrieveEthRequest, RetrieveEthStatus,
    WithdrawalArg, WithdrawalDetail, WithdrawalError, WithdrawalSearchParameter,
};
use ic_cketh_minter::erc20::CkTokenSymbol;
use ic_cketh_minter::eth_logs::{
    EventSource, LedgerSubaccount, ReceivedErc20Event, ReceivedEthEvent,
};
use ic_cketh_minter::guard::{deposit_registration_guard, retrieve_withdraw_guard};
use ic_cketh_minter::ledger_client::{LedgerBurnError, LedgerClient};
use ic_cketh_minter::lifecycle::MinterArg;
use ic_cketh_minter::logs::INFO;
use ic_cketh_minter::memo::{self, BurnMemo};
use ic_cketh_minter::numeric::{Erc20Value, LedgerBurnIndex, Wei};
use ic_cketh_minter::runtime::IC_CANISTER_RUNTIME;
use ic_cketh_minter::state::audit::{Event, EventType, process_event};
use ic_cketh_minter::state::automatic_deposits::{
    DepositRequest, DepositStatusInfo, RegisterDepositError,
};
use ic_cketh_minter::state::eth_logs_scraping::{LogScrapingId, LogScrapingInfo};
use ic_cketh_minter::state::sweep_observations::SweepObservations;
use ic_cketh_minter::state::transactions::{
    AuthorizedSweepItem, Erc20WithdrawalRequest, EthWithdrawalRequest, Reimbursed,
    ReimbursementIndex, ReimbursementRequest, SweepRequest,
};
use ic_cketh_minter::state::{
    STATE, State, lazy_call_ecdsa_public_key, mutate_state, read_state, transactions,
};
use ic_cketh_minter::sweep::{create_pending_sweeper_requests, process_sweeper_transactions};
use ic_cketh_minter::sweeper::fund_sweeper_address;
use ic_cketh_minter::time::IC_TIME_PROVIDER;
use ic_cketh_minter::timed_sized_map::Timestamp;
use ic_cketh_minter::tx::lazy_refresh_gas_fee_estimate;
use ic_cketh_minter::withdraw::{
    CKERC20_WITHDRAWAL_TRANSACTION_GAS_LIMIT, CKETH_WITHDRAWAL_TRANSACTION_GAS_LIMIT,
    process_reimbursement, process_retrieve_eth_requests,
};
use ic_cketh_minter::{
    BALANCE_SCAN_INTERVAL, PROCESS_ETH_RETRIEVE_TRANSACTIONS_INTERVAL, PROCESS_REIMBURSEMENT,
    PROCESS_SWEEPER_TRANSACTIONS_INTERVAL, REFRESH_LATEST_BLOCK_HEIGHT_INTERVAL,
    SCRAPING_ETH_LOGS_INTERVAL, SWEEP_ENQUEUE_INTERVAL, SWEEPER_FUNDING_INTERVAL, state, storage,
};
use ic_cketh_minter::{endpoints, erc20};
use ic_ethereum_types::Address;
use ic_http_types::{HttpRequest, HttpResponse, HttpResponseBuilder};
use icrc_ledger_types::icrc1::account::Account;
use icrc_ledger_types::icrc21::errors::Icrc21Error;
use icrc_ledger_types::icrc21::requests::ConsentMessageRequest;
use icrc_ledger_types::icrc21::responses::ConsentInfo;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::TryFrom;
use std::str::FromStr;
use std::time::Duration;

mod dashboard;

pub const SEPOLIA_TEST_CHAIN_ID: u64 = 11155111;
pub const CKETH_LEDGER_TRANSACTION_FEE: Wei = Wei::new(2_000_000_000_000_u128);

fn validate_caller_not_anonymous() -> candid::Principal {
    let principal = ic_cdk::api::msg_caller();
    if principal == candid::Principal::anonymous() {
        panic!("anonymous principal is not allowed");
    }
    principal
}

fn validate_ckerc20_active() {
    if !read_state(State::is_ckerc20_feature_active) {
        ic_cdk::trap("ckERC20 feature is disabled");
    }
}

fn setup_timers() {
    ic_cdk_timers::set_timer(Duration::from_secs(0), async {
        // Initialize the minter's public key to make the address known.
        let _ = lazy_call_ecdsa_public_key(&IC_CANISTER_RUNTIME).await;
        // Sequenced after the key rather than scheduled on a delay: the sweeper address cannot be
        // derived without it, and a delay only guesses at when it will be cached. Running here also
        // keeps the two off separate tasks, since two concurrent `ecdsa_public_key` calls trap.
        fund_sweeper_address(&IC_TIME_PROVIDER).await;
    });
    // Start scraping logs immediately after the install, then repeat with the interval.
    ic_cdk_timers::set_timer(Duration::from_secs(0), async {
        scrape_logs(&IC_TIME_PROVIDER).await;
    });
    ic_cdk_timers::set_timer_interval(SCRAPING_ETH_LOGS_INTERVAL, async || {
        scrape_logs(&IC_TIME_PROVIDER).await;
    });
    // Refresh the latest block height immediately after the install, then repeat
    // with the interval.
    ic_cdk_timers::set_timer(Duration::from_secs(0), async {
        refresh_latest_block_height().await;
    });
    ic_cdk_timers::set_timer_interval(REFRESH_LATEST_BLOCK_HEIGHT_INTERVAL, async || {
        refresh_latest_block_height().await;
    });
    ic_cdk_timers::set_timer_interval(PROCESS_ETH_RETRIEVE_TRANSACTIONS_INTERVAL, async || {
        process_retrieve_eth_requests(IC_CANISTER_RUNTIME).await;
    });
    ic_cdk_timers::set_timer_interval(SWEEP_ENQUEUE_INTERVAL, async || {
        create_pending_sweeper_requests(&IC_CANISTER_RUNTIME).await;
    });
    ic_cdk_timers::set_timer_interval(PROCESS_SWEEPER_TRANSACTIONS_INTERVAL, async || {
        process_sweeper_transactions(IC_CANISTER_RUNTIME).await;
    });
    ic_cdk_timers::set_timer_interval(PROCESS_REIMBURSEMENT, async || {
        process_reimbursement(&IC_TIME_PROVIDER).await;
    });
    ic_cdk_timers::set_timer(Duration::from_secs(0), async {
        balance_scan(&IC_TIME_PROVIDER).await;
    });
    ic_cdk_timers::set_timer_interval(BALANCE_SCAN_INTERVAL, async || {
        balance_scan(&IC_TIME_PROVIDER).await;
    });
    ic_cdk_timers::set_timer_interval(SWEEPER_FUNDING_INTERVAL, async || {
        fund_sweeper_address(&IC_TIME_PROVIDER).await;
    });
}

#[init]
fn init(arg: MinterArg) {
    match arg {
        MinterArg::InitArg(init_arg) => {
            log!(INFO, "[init]: initialized minter with arg: {:?}", init_arg);
            STATE.with(|cell| {
                storage::record_event(EventType::Init(init_arg.clone()), &IC_TIME_PROVIDER);
                *cell.borrow_mut() =
                    Some(State::try_from(init_arg).expect("BUG: failed to initialize minter"))
            });
            mutate_state(|s| {
                s.sweep_observations =
                    SweepObservations::started_at(Timestamp::from_nanos(ic_cdk::api::time()))
            });
        }
        MinterArg::UpgradeArg(_) => {
            ic_cdk::trap("cannot init canister state with upgrade args");
        }
    }
    setup_timers();
}

fn emit_preupgrade_events() {
    read_state(|s| {
        for (id, scraping_state) in s.log_scrapings.iter() {
            let block_number = scraping_state.last_scraped_block_number();
            let event = match id {
                LogScrapingId::EthDepositWithoutSubaccount => {
                    EventType::SyncedToBlock { block_number }
                }
                LogScrapingId::Erc20DepositWithoutSubaccount => {
                    EventType::SyncedErc20ToBlock { block_number }
                }
                LogScrapingId::EthOrErc20DepositWithSubaccount => {
                    EventType::SyncedDepositWithSubaccountToBlock { block_number }
                }
            };
            storage::record_event(event, &IC_TIME_PROVIDER);
        }
    });

    let registry = read_state(|s| s.automatic_deposits.watchlist_snapshot());
    if !registry.registrations.is_empty() {
        storage::record_event(
            EventType::RegisteredDepositAddresses(registry),
            &IC_TIME_PROVIDER,
        );
    }
}

#[pre_upgrade]
fn pre_upgrade() {
    emit_preupgrade_events();
}

#[post_upgrade]
fn post_upgrade(minter_arg: Option<MinterArg>) {
    use ic_cketh_minter::lifecycle;
    match minter_arg {
        Some(MinterArg::InitArg(_)) => {
            ic_cdk::trap("cannot upgrade canister state with init args");
        }
        Some(MinterArg::UpgradeArg(upgrade_args)) => {
            lifecycle::post_upgrade(Some(upgrade_args), &IC_TIME_PROVIDER)
        }
        None => lifecycle::post_upgrade(None, &IC_TIME_PROVIDER),
    }
    setup_timers();
}

#[update]
async fn minter_address() -> String {
    state::minter_address(&IC_CANISTER_RUNTIME)
        .await
        .to_string()
}

#[update]
async fn deposit_eth(arg: DepositEthArg) -> Result<DepositEthResponse, DepositEthError> {
    let account = deposit_account(arg.owner, arg.subaccount, &arg.mode);
    // Held for the whole call, including across the ECDSA public key fetch in `arm_deposit`, so
    // that the status check and the registration that follows it cannot be interleaved with
    // another deposit registration for an account of the same owner.
    let _guard = deposit_registration_guard(account.owner).unwrap_or_else(|e| {
        ic_cdk::trap(format!(
            "Failed retrieving guard for principal {}: {e:?}",
            account.owner
        ))
    });
    Ok(DepositEthResponse::new(
        arm_deposit(account, Asset::Eth).await?,
        min_deposit(&Asset::Eth),
    ))
}

#[update]
async fn deposit_erc20(arg: DepositErc20Arg) -> Result<DepositErc20Response, DepositErc20Error> {
    validate_ckerc20_active();
    let account = deposit_account(arg.owner, arg.subaccount, &arg.mode);
    // Held for the whole call, including across the ECDSA public key fetch in `arm_deposit`, so
    // that the status check and the registration that follows it cannot be interleaved with
    // another deposit registration for an account of the same owner.
    let _guard = deposit_registration_guard(account.owner).unwrap_or_else(|e| {
        ic_cdk::trap(format!(
            "Failed retrieving guard for principal {}: {e:?}",
            account.owner
        ))
    });
    let token = Address::from_str(&arg.erc20_contract_address)
        .unwrap_or_else(|e| ic_cdk::trap(format!("ERROR: invalid ERC-20 contract address: {e}")));
    if !read_state(|s| s.is_supported_ckerc20(&token)) {
        let supported_tokens: BTreeSet<_> = read_state(|s| {
            s.supported_ck_erc20_tokens()
                .map(|token| token.into())
                .collect()
        });
        return Err(DepositErc20Error::TokenNotSupported {
            supported_tokens: Vec::from_iter(supported_tokens),
        });
    }
    Ok(DepositErc20Response::new(
        arm_deposit(account, Asset::Erc20(token)).await?,
        token,
        min_deposit(&Asset::Erc20(token)),
    ))
}

/// The account whose deposit address a `deposit_eth` or `deposit_erc20` call arms: `owner`, or the
/// caller if it is not given, with the given subaccount. Traps if the caller or the owner is
/// anonymous, since anyone could spend from an anonymous account, and if `mode` still carries a
/// subaccount, since it would be ambiguous which of the two subaccounts is meant.
fn deposit_account(
    owner: Option<candid::Principal>,
    subaccount: Option<[u8; 32]>,
    mode: &DepositMode,
) -> Account {
    let caller = validate_caller_not_anonymous();
    let DepositMode::Unsponsored {
        subaccount: mode_subaccount,
    } = mode;
    if mode_subaccount.is_some() {
        ic_cdk::trap(
            "the subaccount of the deposit mode is no longer supported, set the subaccount of the argument instead",
        );
    }
    let owner = owner.unwrap_or(caller);
    if owner == candid::Principal::anonymous() {
        ic_cdk::trap("anonymous owner is not allowed");
    }
    Account { owner, subaccount }
}

async fn arm_deposit(
    account: Account,
    asset: Asset,
) -> Result<DepositStatusInfo, RegisterDepositError> {
    let request = DepositRequest::new(account, asset);
    let now = Timestamp::from_nanos(ic_cdk::api::time());

    if let Some(status) = read_state(|s| s.automatic_deposits.deposit_status(now, &request)) {
        record_registration(&asset, "existing");
        return Ok(status);
    }

    // Not armed yet: register. Ensure the minter's ECDSA public key has been fetched and cached in
    // the state so that the (synchronous) registration below can derive the address.
    state::lazy_call_ecdsa_public_key_with_chain_code(&IC_CANISTER_RUNTIME).await;
    let now = Timestamp::from_nanos(ic_cdk::api::time());
    // Re-check the status after the await: a concurrent balance scan may have detected a deposit and
    // moved this pair into the sweep queue while we waited for the ECDSA key (only possible right
    // after an upgrade, before the key is cached). Returning its status here keeps `register_deposit_
    // address` from trying to re-arm an already-swept pair. From here on the call is synchronous, so
    // no further scan can interleave before the registration below.
    if let Some(status) = read_state(|s| s.automatic_deposits.deposit_status(now, &request)) {
        record_registration(&asset, "existing");
        return Ok(status);
    }
    let registration = mutate_state(|s| s.register_deposit_address(now, account, asset));
    record_registration(
        &asset,
        match &registration {
            Ok(_) => "armed",
            Err(RegisterDepositError::TooManyActiveDeposits) => "watchlist_full",
            Err(RegisterDepositError::TooManyAssetsForAccount) => "account_asset_limit",
            Err(RegisterDepositError::KeyNotInitialized) => "key_not_initialized",
        },
    );
    registration?;
    Ok(
        read_state(|s| s.automatic_deposits.deposit_status(now, &request))
            .expect("BUG: a just-registered pair must report a Scanning status"),
    )
}

/// The asset kinds and outcomes [`record_registration`] counts under. The metric exports every
/// combination from zero, so the first request of each kind shows up as an increase.
const REGISTRATION_ASSETS: [&str; 2] = ["eth", "erc20"];
const REGISTRATION_OUTCOMES: [&str; 5] = [
    "armed",
    "existing",
    "watchlist_full",
    "account_asset_limit",
    "key_not_initialized",
];

/// Counts one deposit-address registration request for the
/// `cketh_minter_deposit_registrations_total` metric.
fn record_registration(asset: &Asset, outcome: &'static str) {
    let kind = match asset {
        Asset::Eth => "eth",
        Asset::Erc20(_) => "erc20",
    };
    mutate_state(|s| *s.deposit_registrations.entry((kind, outcome)).or_default() += 1);
}

#[query]
async fn smart_contract_address() -> String {
    read_state(|s| {
        s.log_scrapings
            .contract_address(LogScrapingId::EthDepositWithoutSubaccount)
            .cloned()
    })
    .map(|a| a.to_string())
    .unwrap_or("N/A".to_string())
}

/// Estimate price of EIP-1559 transaction based on the
/// `base_fee_per_gas` included in the last finalized block.
#[query]
async fn eip_1559_transaction_price(
    token: Option<Eip1559TransactionPriceArg>,
) -> Eip1559TransactionPrice {
    let gas_limit = match token {
        None => CKETH_WITHDRAWAL_TRANSACTION_GAS_LIMIT,
        Some(Eip1559TransactionPriceArg { ckerc20_ledger_id }) => {
            match read_state(|s| s.find_ck_erc20_token_by_ledger_id(&ckerc20_ledger_id)) {
                Some(_) => CKERC20_WITHDRAWAL_TRANSACTION_GAS_LIMIT,
                None => {
                    if ckerc20_ledger_id == read_state(|s| s.cketh_ledger_id) {
                        CKETH_WITHDRAWAL_TRANSACTION_GAS_LIMIT
                    } else {
                        ic_cdk::trap(format!(
                            "ERROR: Unsupported ckERC20 token ledger {ckerc20_ledger_id}"
                        ))
                    }
                }
            }
        }
    };
    match read_state(|s| s.last_transaction_price_estimate.clone()) {
        Some((ts, estimate)) => {
            let mut result = Eip1559TransactionPrice::from(estimate.to_price(gas_limit));
            result.timestamp = Some(ts);
            result
        }
        None => ic_cdk::trap("ERROR: last transaction price estimate is not available"),
    }
}

/// Returns the current parameters used by the minter.
/// This includes information that can be retrieved form other endpoints as well.
/// To retain some flexibility in the API all fields in the return value are optional.
#[allow(deprecated)]
#[query]
async fn get_minter_info() -> MinterInfo {
    read_state(|s| {
        let (erc20_balances, supported_ckerc20_tokens, minimum_deposit_amounts) =
            if s.is_ckerc20_feature_active() {
                let (balances, tokens) = s
                    .supported_ck_erc20_tokens()
                    .map(|token| {
                        (
                            Erc20Balance {
                                erc20_contract_address: token.erc20_contract_address.to_string(),
                                balance: s
                                    .erc20_balances
                                    .balance_of(&token.erc20_contract_address)
                                    .into(),
                            },
                            endpoints::CkErc20Token::from(token),
                        )
                    })
                    .unzip();
                let minimum_deposit_amounts = s
                    .supported_ck_erc20_tokens()
                    .map(|token| Erc20MinimumDeposit {
                        erc20_contract_address: token.erc20_contract_address.to_string(),
                        minimum_deposit_amount: min_deposit(&Asset::Erc20(
                            token.erc20_contract_address,
                        ))
                        .into(),
                    })
                    .collect();
                (Some(balances), Some(tokens), Some(minimum_deposit_amounts))
            } else {
                (None, None, None)
            };

        let LogScrapingInfo {
            eth_helper_contract_address,
            last_eth_scraped_block_number,
            erc20_helper_contract_address,
            last_erc20_scraped_block_number,
            deposit_with_subaccount_helper_contract_address,
            last_deposit_with_subaccount_scraped_block_number,
        } = s.log_scrapings.info();

        MinterInfo {
            minter_address: s.minter_address().map(|a| a.to_string()),
            sweeper_address: s.sweeper_address().map(|a| a.to_string()),
            smart_contract_address: eth_helper_contract_address.clone(),
            eth_helper_contract_address,
            erc20_helper_contract_address,
            deposit_with_subaccount_helper_contract_address,
            sweeper_contract_address: s.sweeper_contract_address.map(|a| a.to_string()),
            supported_ckerc20_tokens,
            minimum_withdrawal_amount: Some(s.cketh_minimum_withdrawal_amount.into()),
            ethereum_block_height: Some(s.ethereum_block_height.clone()),
            last_observed_block_number: s.last_observed_block_number.map(|n| n.into()),
            eth_balance: Some(s.eth_balance.eth_balance().into()),
            last_gas_fee_estimate: s.last_transaction_price_estimate.as_ref().map(
                |(timestamp, estimate)| GasFeeEstimate {
                    max_fee_per_gas: estimate.estimate_max_fee_per_gas().into(),
                    max_priority_fee_per_gas: estimate.max_priority_fee_per_gas.into(),
                    timestamp: *timestamp,
                },
            ),
            erc20_balances,
            minimum_deposit_amounts,
            minimum_eth_deposit_amount: Some(min_deposit(&Asset::Eth).into()),
            last_eth_scraped_block_number,
            last_erc20_scraped_block_number,
            last_deposit_with_subaccount_scraped_block_number,
            cketh_ledger_id: Some(s.cketh_ledger_id),
            evm_rpc_id: Some(s.evm_rpc_id),
        }
    })
}

#[update]
async fn withdraw_eth(
    WithdrawalArg {
        amount,
        recipient,
        from_subaccount,
    }: WithdrawalArg,
) -> Result<RetrieveEthRequest, WithdrawalError> {
    let caller = validate_caller_not_anonymous();
    let _guard = retrieve_withdraw_guard(caller).unwrap_or_else(|e| {
        ic_cdk::trap(format!(
            "Failed retrieving guard for principal {caller}: {e:?}"
        ))
    });

    let destination = validate_address_as_destination(&recipient).map_err(|e| match e {
        AddressValidationError::Invalid { .. } | AddressValidationError::NotSupported(_) => {
            ic_cdk::trap(e.to_string())
        }
        AddressValidationError::Blocked(address) => WithdrawalError::RecipientAddressBlocked {
            address: address.to_string(),
        },
    })?;

    let amount = Wei::try_from(amount).expect("failed to convert Nat to u256");

    let minimum_withdrawal_amount = read_state(|s| s.cketh_minimum_withdrawal_amount);
    if amount < minimum_withdrawal_amount {
        return Err(WithdrawalError::AmountTooLow {
            min_withdrawal_amount: minimum_withdrawal_amount.into(),
        });
    }

    let client = read_state(LedgerClient::cketh_ledger_from_state);
    let now = ic_cdk::api::time();
    log!(INFO, "[withdraw]: burning {:?}", amount);
    match client
        .burn_from(
            Account {
                owner: caller,
                subaccount: from_subaccount,
            },
            amount,
            BurnMemo::Convert {
                to_address: destination,
            },
        )
        .await
    {
        Ok(ledger_burn_index) => {
            let withdrawal_request = EthWithdrawalRequest {
                withdrawal_amount: amount,
                destination,
                ledger_burn_index,
                from: caller,
                from_subaccount: from_subaccount.and_then(LedgerSubaccount::from_bytes),
                created_at: Some(now),
            };

            log!(
                INFO,
                "[withdraw]: queuing withdrawal request {:?}",
                withdrawal_request,
            );

            mutate_state(|s| {
                process_event(
                    s,
                    EventType::AcceptedEthWithdrawalRequest(withdrawal_request.clone()),
                    &IC_TIME_PROVIDER,
                );
            });
            Ok(RetrieveEthRequest::from(withdrawal_request))
        }
        Err(e) => Err(WithdrawalError::from(e)),
    }
}

#[update]
async fn retrieve_eth_status(block_index: u64) -> RetrieveEthStatus {
    let ledger_burn_index = LedgerBurnIndex::new(block_index);
    read_state(|s| {
        s.withdrawal_transactions
            .transaction_status(&ledger_burn_index)
    })
}

#[query]
async fn withdrawal_status(parameter: WithdrawalSearchParameter) -> Vec<WithdrawalDetail> {
    use transactions::WithdrawalRequest::*;
    let parameter = transactions::WithdrawalSearchParameter::try_from(parameter).unwrap();
    read_state(|s| {
        s.withdrawal_transactions
            .withdrawal_status(&parameter)
            .into_iter()
            .map(|(request, status, tx)| WithdrawalDetail {
                withdrawal_id: *request.cketh_ledger_burn_index().as_ref(),
                recipient_address: request.payee().to_string(),
                token_symbol: match request {
                    CkEth(_) | SweeperFunding(_) => {
                        CkTokenSymbol::cketh_symbol_from_state(s).to_string()
                    }
                    CkErc20(r) => s
                        .ckerc20_tokens
                        .get_alt(&r.erc20_contract_address)
                        .unwrap()
                        .to_string(),
                },
                withdrawal_amount: match request {
                    CkEth(r) => r.withdrawal_amount.into(),
                    CkErc20(r) => r.withdrawal_amount.into(),
                    SweeperFunding(r) => r.withdrawal_amount.into(),
                },
                max_transaction_fee: match (request, tx) {
                    (CkEth(_) | SweeperFunding(_), None) => None,
                    (CkEth(r), Some(tx)) => {
                        r.withdrawal_amount.checked_sub(tx.amount).map(|x| x.into())
                    }
                    (SweeperFunding(r), Some(tx)) => {
                        r.withdrawal_amount.checked_sub(tx.amount).map(|x| x.into())
                    }
                    (CkErc20(r), _) => Some(r.max_transaction_fee.into()),
                },
                from: request.from(),
                from_subaccount: request
                    .from_subaccount()
                    .cloned()
                    .map(LedgerSubaccount::to_bytes),
                status,
            })
            .collect()
    })
}

#[update]
#[allow(clippy::result_large_err)]
async fn withdraw_erc20(
    WithdrawErc20Arg {
        amount,
        ckerc20_ledger_id,
        recipient,
        from_cketh_subaccount,
        from_ckerc20_subaccount,
    }: WithdrawErc20Arg,
) -> Result<RetrieveErc20Request, WithdrawErc20Error> {
    validate_ckerc20_active();
    let caller = validate_caller_not_anonymous();
    let _guard = retrieve_withdraw_guard(caller).unwrap_or_else(|e| {
        ic_cdk::trap(format!(
            "Failed retrieving guard for principal {caller}: {e:?}"
        ))
    });

    let destination = validate_address_as_destination(&recipient).map_err(|e| match e {
        AddressValidationError::Invalid { .. } | AddressValidationError::NotSupported(_) => {
            ic_cdk::trap(e.to_string())
        }
        AddressValidationError::Blocked(address) => WithdrawErc20Error::RecipientAddressBlocked {
            address: address.to_string(),
        },
    })?;
    let ckerc20_withdrawal_amount =
        Erc20Value::try_from(amount).expect("ERROR: failed to convert Nat to u256");

    let ckerc20_token = read_state(|s| s.find_ck_erc20_token_by_ledger_id(&ckerc20_ledger_id))
        .ok_or_else(|| {
            let supported_ckerc20_tokens: BTreeSet<_> = read_state(|s| {
                s.supported_ck_erc20_tokens()
                    .map(|token| token.into())
                    .collect()
            });
            WithdrawErc20Error::TokenNotSupported {
                supported_tokens: Vec::from_iter(supported_ckerc20_tokens),
            }
        })?;
    let cketh_ledger = read_state(LedgerClient::cketh_ledger_from_state);
    let erc20_tx_fee = estimate_erc20_transaction_fee().await.ok_or_else(|| {
        WithdrawErc20Error::TemporarilyUnavailable("Failed to retrieve current gas fee".to_string())
    })?;
    let cketh_account = Account {
        owner: caller,
        subaccount: from_cketh_subaccount,
    };
    let ckerc20_account = Account {
        owner: caller,
        subaccount: from_ckerc20_subaccount,
    };
    let now = ic_cdk::api::time();
    log!(
        INFO,
        "[withdraw_erc20]: burning {:?} ckETH from account {}",
        erc20_tx_fee,
        cketh_account
    );
    match cketh_ledger
        .burn_from(
            cketh_account,
            erc20_tx_fee,
            BurnMemo::Erc20GasFee {
                ckerc20_token_symbol: ckerc20_token.ckerc20_token_symbol.clone(),
                ckerc20_withdrawal_amount,
                to_address: destination,
            },
        )
        .await
    {
        Ok(cketh_ledger_burn_index) => {
            log!(
                INFO,
                "[withdraw_erc20]: burning {} {} from account {}",
                ckerc20_withdrawal_amount,
                ckerc20_token.ckerc20_token_symbol,
                ckerc20_account
            );
            match LedgerClient::ckerc20_ledger(&ckerc20_token)
                .burn_from(
                    ckerc20_account,
                    ckerc20_withdrawal_amount,
                    BurnMemo::Erc20Convert {
                        ckerc20_withdrawal_id: cketh_ledger_burn_index.get(),
                        to_address: destination,
                    },
                )
                .await
            {
                Ok(ckerc20_ledger_burn_index) => {
                    let withdrawal_request = Erc20WithdrawalRequest {
                        max_transaction_fee: erc20_tx_fee,
                        withdrawal_amount: ckerc20_withdrawal_amount,
                        destination,
                        cketh_ledger_burn_index,
                        ckerc20_ledger_id: ckerc20_token.ckerc20_ledger_id,
                        ckerc20_ledger_burn_index,
                        erc20_contract_address: ckerc20_token.erc20_contract_address,
                        from: caller,
                        from_subaccount: from_ckerc20_subaccount
                            .and_then(LedgerSubaccount::from_bytes),
                        created_at: now,
                    };
                    log!(
                        INFO,
                        "[withdraw_erc20]: queuing withdrawal request {:?}",
                        withdrawal_request
                    );
                    mutate_state(|s| {
                        process_event(
                            s,
                            EventType::AcceptedErc20WithdrawalRequest(withdrawal_request.clone()),
                            &IC_TIME_PROVIDER,
                        );
                    });
                    Ok(RetrieveErc20Request::from(withdrawal_request))
                }
                Err(ckerc20_burn_error) => {
                    let reimbursed_amount = match &ckerc20_burn_error {
                        LedgerBurnError::TemporarilyUnavailable { .. } => erc20_tx_fee, //don't penalize user in case of an error outside of their control
                        LedgerBurnError::InsufficientFunds { .. }
                        | LedgerBurnError::AmountTooLow { .. }
                        | LedgerBurnError::InsufficientAllowance { .. } => erc20_tx_fee
                            .checked_sub(CKETH_LEDGER_TRANSACTION_FEE)
                            .unwrap_or(Wei::ZERO),
                    };
                    if reimbursed_amount > Wei::ZERO {
                        let reimbursement_request = ReimbursementRequest {
                            ledger_burn_index: cketh_ledger_burn_index,
                            reimbursed_amount: reimbursed_amount.change_units(),
                            to: cketh_account.owner,
                            to_subaccount: cketh_account
                                .subaccount
                                .and_then(LedgerSubaccount::from_bytes),
                            transaction_hash: None,
                        };
                        mutate_state(|s| {
                            process_event(
                                s,
                                EventType::FailedErc20WithdrawalRequest(reimbursement_request),
                                &IC_TIME_PROVIDER,
                            );
                        });
                    }
                    Err(WithdrawErc20Error::CkErc20LedgerError {
                        cketh_block_index: Nat::from(cketh_ledger_burn_index.get()),
                        error: ckerc20_burn_error.into(),
                    })
                }
            }
        }
        Err(cketh_burn_error) => Err(WithdrawErc20Error::CkEthLedgerError {
            error: cketh_burn_error.into(),
        }),
    }
}

async fn estimate_erc20_transaction_fee() -> Option<Wei> {
    lazy_refresh_gas_fee_estimate(&IC_TIME_PROVIDER)
        .await
        .map(|gas_fee_estimate| {
            gas_fee_estimate
                .to_price(CKERC20_WITHDRAWAL_TRANSACTION_GAS_LIMIT)
                .max_transaction_fee()
        })
}

#[update]
async fn icrc21_canister_call_consent_message(
    consent_msg_request: ConsentMessageRequest,
) -> Result<ConsentInfo, Icrc21Error> {
    ic_cketh_minter::icrc21::icrc21_canister_call_consent_message(consent_msg_request).await
}

#[query]
fn icrc10_supported_standards() -> Vec<ic_cketh_minter::icrc21::StandardRecord> {
    ic_cketh_minter::icrc21::icrc10_supported_standards()
}

#[query]
fn is_address_blocked(address_string: String) -> bool {
    let address = Address::from_str(&address_string)
        .unwrap_or_else(|e| ic_cdk::trap(format!("invalid recipient address: {e:?}")));
    ic_cketh_minter::blocklist::is_blocked(&address)
}

#[update]
async fn add_ckerc20_token(erc20_token: AddCkErc20Token) {
    let orchestrator_id = read_state(|s| s.ledger_suite_orchestrator_id)
        .unwrap_or_else(|| ic_cdk::trap("ERROR: ERC-20 feature is not activated"));
    if orchestrator_id != ic_cdk::api::msg_caller() {
        ic_cdk::trap(format!(
            "ERROR: only the orchestrator {orchestrator_id} can add ERC-20 tokens"
        ));
    }
    let ckerc20_token = erc20::CkErc20Token::try_from(erc20_token)
        .unwrap_or_else(|e| ic_cdk::trap(format!("ERROR: {e}")));
    mutate_state(|s| {
        process_event(
            s,
            EventType::AddedCkErc20Token(ckerc20_token),
            &IC_TIME_PROVIDER,
        )
    });
}

#[update]
async fn get_canister_status() -> ic_cdk_management_canister::CanisterStatusResult {
    ic_cdk_management_canister::canister_status(&ic_cdk_management_canister::CanisterStatusArgs {
        canister_id: ic_cdk::api::canister_self(),
    })
    .await
    .expect("failed to fetch canister status")
}

#[query]
fn get_events(arg: GetEventsArg) -> GetEventsResult {
    use ic_cketh_minter::endpoints::events::{
        AccessListItem, AuthorizedSweepItem as CandidAuthorizedSweepItem,
        ReimbursementIndex as CandidReimbursementIndex,
        SignedAuthorization as CandidSignedAuthorization,
        TransactionReceipt as CandidTransactionReceipt,
        TransactionSignature as CandidTransactionSignature,
        TransactionStatus as CandidTransactionStatus, UnsignedSweeperTransaction,
        UnsignedTransaction,
    };
    use ic_cketh_minter::eth_rpc_client::responses::TransactionReceipt;
    use ic_cketh_minter::tx::{
        SignableTransaction, SignedAuthorization, SweepTransaction, TransactionSignature,
    };
    use serde_bytes::ByteBuf;

    const MAX_EVENTS_PER_RESPONSE: u64 = 100;

    fn map_event_source(
        EventSource {
            transaction_hash,
            log_index,
        }: EventSource,
    ) -> CandidEventSource {
        CandidEventSource {
            transaction_hash: transaction_hash.to_string(),
            log_index: log_index.into(),
        }
    }

    fn map_reimbursement_index(index: ReimbursementIndex) -> CandidReimbursementIndex {
        match index {
            ReimbursementIndex::CkEth { ledger_burn_index } => CandidReimbursementIndex::CkEth {
                ledger_burn_index: ledger_burn_index.get().into(),
            },
            ReimbursementIndex::CkErc20 {
                cketh_ledger_burn_index,
                ledger_id,
                ckerc20_ledger_burn_index,
            } => CandidReimbursementIndex::CkErc20 {
                cketh_ledger_burn_index: cketh_ledger_burn_index.get().into(),
                ledger_id,
                ckerc20_ledger_burn_index: ckerc20_ledger_burn_index.get().into(),
            },
        }
    }

    fn map_unsigned_transaction<T: SignableTransaction>(tx: &T) -> UnsignedTransaction {
        UnsignedTransaction {
            chain_id: tx.chain_id().into(),
            nonce: tx.nonce().into(),
            max_priority_fee_per_gas: tx.max_priority_fee_per_gas().into(),
            max_fee_per_gas: tx.max_fee_per_gas().into(),
            gas_limit: tx.gas_limit().into(),
            destination: tx.destination().to_string(),
            value: (*tx.amount()).into(),
            data: ByteBuf::from(tx.data().to_vec()),
            access_list: tx
                .access_list()
                .0
                .iter()
                .map(|item| AccessListItem {
                    address: item.address.to_string(),
                    storage_keys: item
                        .storage_keys
                        .iter()
                        .map(|key| ByteBuf::from(key.0.to_vec()))
                        .collect(),
                })
                .collect(),
        }
    }

    fn map_unsigned_sweeper_transaction(tx: &SweepTransaction) -> UnsignedSweeperTransaction {
        UnsignedSweeperTransaction {
            transaction: map_unsigned_transaction(tx),
            authorization_list: map_authorizations(tx.authorizations()),
        }
    }

    fn map_signature(signature: &TransactionSignature) -> CandidTransactionSignature {
        CandidTransactionSignature {
            y_parity: signature.signature_y_parity,
            r: ByteBuf::from(signature.r.to_be_bytes()),
            s: ByteBuf::from(signature.s.to_be_bytes()),
        }
    }

    fn map_authorized_sweep_items(items: &[AuthorizedSweepItem]) -> Vec<CandidAuthorizedSweepItem> {
        items
            .iter()
            .map(
                |AuthorizedSweepItem {
                     item,
                     authorization,
                 }| CandidAuthorizedSweepItem {
                    deposit: item.deposit.as_address().to_string(),
                    owner: item.account.owner,
                    subaccount: item.account.subaccount.map(ByteBuf::from),
                    attestation: map_signature(&item.attestation),
                    authorization: authorization.as_ref().map(|authorization| {
                        map_authorizations(std::slice::from_ref(authorization))
                            .pop()
                            .expect("BUG: one authorization in, one out")
                    }),
                },
            )
            .collect()
    }

    fn map_authorizations(
        authorizations: &[SignedAuthorization],
    ) -> Vec<CandidSignedAuthorization> {
        authorizations
            .iter()
            .map(|authorization| CandidSignedAuthorization {
                chain_id: authorization.chain_id.into(),
                delegate: authorization.delegate.to_string(),
                nonce: authorization.nonce.into(),
                signature: CandidTransactionSignature {
                    y_parity: authorization.y_parity,
                    r: ByteBuf::from(authorization.r.to_be_bytes()),
                    s: ByteBuf::from(authorization.s.to_be_bytes()),
                },
            })
            .collect()
    }

    fn map_transaction_receipt(receipt: TransactionReceipt) -> CandidTransactionReceipt {
        use ic_cketh_minter::eth_rpc_client::responses::TransactionStatus;
        CandidTransactionReceipt {
            block_hash: receipt.block_hash.to_string(),
            block_number: receipt.block_number.into(),
            effective_gas_price: receipt.effective_gas_price.into(),
            gas_used: receipt.gas_used.into(),
            status: match receipt.status {
                TransactionStatus::Success => CandidTransactionStatus::Success,
                TransactionStatus::Failure => CandidTransactionStatus::Failure,
            },
            transaction_hash: receipt.transaction_hash.to_string(),
        }
    }

    fn map_event(Event { timestamp, payload }: Event) -> CandidEvent {
        use ic_cketh_minter::endpoints::events::{
            DepositAddressRegistration as CandidDepositAddressRegistration, EventPayload as EP,
        };
        CandidEvent {
            timestamp,
            payload: match payload {
                EventType::RegisteredDepositAddresses(registry) => EP::RegisteredDepositAddresses {
                    scan_window_nanos: registry.scan_window_nanos,
                    capacity: registry.capacity,
                    registrations: registry
                        .registrations
                        .into_iter()
                        .map(|r| CandidDepositAddressRegistration {
                            owner: r.owner,
                            subaccount: r.subaccount,
                            asset: r.asset.into(),
                            address: r.address.to_string(),
                            expires_at_nanos: r.expires_at_nanos.as_nanos(),
                            last_scanned_block: r.last_scanned_block.map(Into::into),
                            scan_count: r.scan_count.into(),
                        })
                        .collect(),
                },
                EventType::AutomaticDepositReceived(deposit) => EP::AutomaticDepositReceived {
                    owner: deposit.owner,
                    subaccount: deposit.subaccount,
                    address: deposit.address.to_string(),
                    asset: deposit.asset.into(),
                    last_scanned_block: deposit.last_scanned_block.into(),
                    scan_count: deposit.scan_count.into(),
                    scanned_balance: deposit.scanned_balance.into(),
                },
                EventType::Init(args) => EP::Init(args),
                EventType::Upgrade(args) => EP::Upgrade(args),
                EventType::AcceptedDeposit(ReceivedEthEvent {
                    transaction_hash,
                    block_number,
                    log_index,
                    from_address,
                    value,
                    principal,
                    subaccount,
                }) => EP::AcceptedDeposit {
                    transaction_hash: transaction_hash.to_string(),
                    block_number: block_number.into(),
                    log_index: log_index.into(),
                    from_address: from_address.to_string(),
                    value: value.into(),
                    principal,
                    subaccount: subaccount.map(|s| s.to_bytes()),
                },
                EventType::AcceptedErc20Deposit(ReceivedErc20Event {
                    transaction_hash,
                    block_number,
                    log_index,
                    from_address,
                    value,
                    principal,
                    erc20_contract_address,
                    subaccount,
                }) => EP::AcceptedErc20Deposit {
                    transaction_hash: transaction_hash.to_string(),
                    block_number: block_number.into(),
                    log_index: log_index.into(),
                    from_address: from_address.to_string(),
                    value: value.into(),
                    principal,
                    erc20_contract_address: erc20_contract_address.to_string(),
                    subaccount: subaccount.map(|s| s.to_bytes()),
                },
                EventType::InvalidDeposit {
                    event_source,
                    reason,
                } => EP::InvalidDeposit {
                    event_source: map_event_source(event_source),
                    reason,
                },
                EventType::MintedCkEth {
                    event_source,
                    mint_block_index,
                } => EP::MintedCkEth {
                    event_source: map_event_source(event_source),
                    mint_block_index: mint_block_index.get().into(),
                },
                EventType::SyncedToBlock { block_number } => EP::SyncedToBlock {
                    block_number: block_number.into(),
                },
                EventType::SyncedErc20ToBlock { block_number } => EP::SyncedErc20ToBlock {
                    block_number: block_number.into(),
                },
                EventType::SyncedDepositWithSubaccountToBlock { block_number } => {
                    EP::SyncedDepositWithSubaccountToBlock {
                        block_number: block_number.into(),
                    }
                }
                EventType::AcceptedEthWithdrawalRequest(EthWithdrawalRequest {
                    withdrawal_amount,
                    destination,
                    ledger_burn_index,
                    from,
                    from_subaccount,
                    created_at,
                }) => EP::AcceptedEthWithdrawalRequest {
                    withdrawal_amount: withdrawal_amount.into(),
                    destination: destination.to_string(),
                    ledger_burn_index: ledger_burn_index.get().into(),
                    from,
                    from_subaccount: from_subaccount.map(LedgerSubaccount::to_bytes),
                    created_at,
                },
                EventType::AcceptedSweeperFundingRequest(EthWithdrawalRequest {
                    withdrawal_amount,
                    destination,
                    ledger_burn_index,
                    from,
                    from_subaccount,
                    created_at,
                }) => EP::AcceptedSweeperFundingRequest {
                    withdrawal_amount: withdrawal_amount.into(),
                    destination: destination.to_string(),
                    ledger_burn_index: ledger_burn_index.get().into(),
                    from,
                    from_subaccount: from_subaccount.map(LedgerSubaccount::to_bytes),
                    created_at,
                },
                EventType::CreatedTransaction {
                    withdrawal_id,
                    transaction,
                } => EP::CreatedTransaction {
                    withdrawal_id: withdrawal_id.get().into(),
                    transaction: map_unsigned_transaction(&transaction),
                },
                EventType::SignedTransaction {
                    withdrawal_id,
                    transaction,
                } => EP::SignedTransaction {
                    withdrawal_id: withdrawal_id.get().into(),
                    raw_transaction: transaction.raw_transaction_hex_string(),
                },
                EventType::ReplacedTransaction {
                    withdrawal_id,
                    transaction,
                } => EP::ReplacedTransaction {
                    withdrawal_id: withdrawal_id.get().into(),
                    transaction: map_unsigned_transaction(&transaction),
                },
                EventType::FinalizedTransaction {
                    withdrawal_id,
                    transaction_receipt,
                } => EP::FinalizedTransaction {
                    withdrawal_id: withdrawal_id.get().into(),
                    transaction_receipt: map_transaction_receipt(transaction_receipt),
                },
                EventType::AttestedDepositAddress { request, signature } => {
                    let account = request.account();
                    EP::AttestedDepositAddress {
                        chain_id: request.chain_id().into(),
                        deposit_helper: request.deposit_helper().to_string(),
                        owner: account.owner,
                        subaccount: account.subaccount.map(ByteBuf::from),
                        attestation: map_signature(&signature),
                    }
                }
                EventType::AuthorizedDepositAddress { request, signature } => {
                    let account = request.account();
                    EP::AuthorizedDepositAddress {
                        owner: account.owner,
                        subaccount: account.subaccount.map(ByteBuf::from),
                        authorization: map_authorizations(&[request.signed_with(signature)])
                            .pop()
                            .expect("BUG: one authorization in, one out"),
                    }
                }
                EventType::AcceptedSweepRequest(SweepRequest {
                    id,
                    destination,
                    asset,
                    items,
                    max_transaction_fee,
                    created_at,
                }) => EP::AcceptedSweepRequest {
                    sweep_id: id.0.into(),
                    destination: destination.to_string(),
                    asset: asset.into(),
                    items: map_authorized_sweep_items(&items),
                    max_transaction_fee: max_transaction_fee.into(),
                    created_at,
                },
                EventType::CreatedSweeperTransaction {
                    sweep_id,
                    transaction,
                } => EP::CreatedSweeperTransaction {
                    sweep_id: sweep_id.0.into(),
                    transaction: map_unsigned_sweeper_transaction(&transaction),
                },
                EventType::SignedSweeperTransaction {
                    sweep_id,
                    transaction,
                } => EP::SignedSweeperTransaction {
                    sweep_id: sweep_id.0.into(),
                    raw_transaction: transaction.raw_transaction_hex_string(),
                },
                EventType::ReplacedSweeperTransaction {
                    sweep_id,
                    transaction,
                } => EP::ReplacedSweeperTransaction {
                    sweep_id: sweep_id.0.into(),
                    transaction: map_unsigned_sweeper_transaction(&transaction),
                },
                EventType::FinalizedSweeperTransaction {
                    sweep_id,
                    transaction_receipt,
                } => EP::FinalizedSweeperTransaction {
                    sweep_id: sweep_id.0.into(),
                    transaction_receipt: map_transaction_receipt(transaction_receipt),
                },
                EventType::ReimbursedEthWithdrawal(Reimbursed {
                    burn_in_block: withdrawal_id,
                    reimbursed_in_block,
                    reimbursed_amount,
                    transaction_hash,
                }) => EP::ReimbursedEthWithdrawal {
                    withdrawal_id: withdrawal_id.get().into(),
                    reimbursed_in_block: reimbursed_in_block.get().into(),
                    reimbursed_amount: reimbursed_amount.into(),
                    transaction_hash: transaction_hash.map(|h| h.to_string()),
                },
                EventType::ReimbursedErc20Withdrawal {
                    cketh_ledger_burn_index,
                    ckerc20_ledger_id,
                    reimbursed,
                } => EP::ReimbursedErc20Withdrawal {
                    withdrawal_id: cketh_ledger_burn_index.get().into(),
                    burn_in_block: reimbursed.burn_in_block.get().into(),
                    ledger_id: ckerc20_ledger_id,
                    reimbursed_in_block: reimbursed.reimbursed_in_block.get().into(),
                    reimbursed_amount: reimbursed.reimbursed_amount.into(),
                    transaction_hash: reimbursed.transaction_hash.map(|h| h.to_string()),
                },
                EventType::SkippedBlockForContract {
                    contract_address,
                    block_number,
                } => EP::SkippedBlock {
                    contract_address: Some(contract_address.to_string()),
                    block_number: block_number.into(),
                },
                EventType::AddedCkErc20Token(token) => EP::AddedCkErc20Token {
                    chain_id: token.erc20_ethereum_network.chain_id().into(),
                    address: token.erc20_contract_address.to_string(),
                    ckerc20_token_symbol: token.ckerc20_token_symbol.to_string(),
                    ckerc20_ledger_id: token.ckerc20_ledger_id,
                },
                EventType::AcceptedErc20WithdrawalRequest(Erc20WithdrawalRequest {
                    max_transaction_fee,
                    withdrawal_amount,
                    destination,
                    cketh_ledger_burn_index,
                    erc20_contract_address,
                    ckerc20_ledger_id,
                    ckerc20_ledger_burn_index,
                    from,
                    from_subaccount,
                    created_at,
                }) => EP::AcceptedErc20WithdrawalRequest {
                    max_transaction_fee: max_transaction_fee.into(),
                    withdrawal_amount: withdrawal_amount.into(),
                    erc20_contract_address: erc20_contract_address.to_string(),
                    destination: destination.to_string(),
                    cketh_ledger_burn_index: cketh_ledger_burn_index.get().into(),
                    ckerc20_ledger_id,
                    ckerc20_ledger_burn_index: ckerc20_ledger_burn_index.get().into(),
                    from,
                    from_subaccount: from_subaccount.map(LedgerSubaccount::to_bytes),
                    created_at,
                },
                EventType::MintedCkErc20 {
                    event_source,
                    mint_block_index,
                    ckerc20_token_symbol,
                    erc20_contract_address,
                } => EP::MintedCkErc20 {
                    event_source: map_event_source(event_source),
                    mint_block_index: mint_block_index.get().into(),
                    ckerc20_token_symbol,
                    erc20_contract_address: erc20_contract_address.to_string(),
                },
                EventType::FailedErc20WithdrawalRequest(ReimbursementRequest {
                    ledger_burn_index,
                    reimbursed_amount,
                    to,
                    to_subaccount,
                    transaction_hash: _,
                }) => EP::FailedErc20WithdrawalRequest {
                    withdrawal_id: ledger_burn_index.get().into(),
                    reimbursed_amount: reimbursed_amount.into(),
                    to,
                    to_subaccount: to_subaccount.map(LedgerSubaccount::to_bytes),
                },
                EventType::QuarantinedDeposit { event_source } => EP::QuarantinedDeposit {
                    event_source: map_event_source(event_source),
                },
                EventType::QuarantinedReimbursement { index } => EP::QuarantinedReimbursement {
                    index: map_reimbursement_index(index),
                },
            },
        }
    }

    let events = storage::with_event_iter(|it| {
        it.skip(arg.start as usize)
            .take(arg.length.min(MAX_EVENTS_PER_RESPONSE) as usize)
            .map(map_event)
            .collect()
    });

    GetEventsResult {
        events,
        total_event_count: storage::total_event_count(),
    }
}

#[query]
fn decode_ledger_memo(args: DecodeLedgerMemoArgs) -> DecodeLedgerMemoResult {
    memo::decode_ledger_memo(args)
}

#[query(hidden = true)]
fn http_request(req: HttpRequest) -> HttpResponse {
    use ic_metrics_encoder::MetricsEncoder;

    if ic_cdk::api::in_replicated_execution() {
        ic_cdk::trap("update call rejected");
    }

    if req.path() == "/metrics" {
        let mut writer = MetricsEncoder::new(vec![], ic_cdk::api::time() as i64 / 1_000_000);

        fn last_processed_block_metric_name(id: &LogScrapingId) -> &'static str {
            match *id {
                LogScrapingId::EthDepositWithoutSubaccount => "cketh_minter_last_processed_block",
                LogScrapingId::Erc20DepositWithoutSubaccount => {
                    "ckerc20_minter_last_processed_block"
                }
                LogScrapingId::EthOrErc20DepositWithSubaccount => {
                    "subaccount_minter_last_processed_block"
                }
            }
        }

        /// Whole seconds elapsed at `now_nanos` since `since_nanos`, or zero when there is nothing
        /// to age.
        fn age_seconds(now_nanos: u64, since_nanos: Option<u64>) -> f64 {
            since_nanos
                .map(|since_nanos| (now_nanos.saturating_sub(since_nanos) / 1_000_000_000) as f64)
                .unwrap_or(0.0)
        }

        fn encode_metrics(w: &mut MetricsEncoder<Vec<u8>>) -> std::io::Result<()> {
            const WASM_PAGE_SIZE_IN_BYTES: f64 = 65536.0;

            read_state(|s| {
                w.encode_gauge(
                    "stable_memory_bytes",
                    ic_cdk::stable::stable_size() as f64 * WASM_PAGE_SIZE_IN_BYTES,
                    "Size of the stable memory allocated by this canister.",
                )?;

                w.encode_gauge(
                    "heap_memory_bytes",
                    heap_memory_size_bytes() as f64,
                    "Size of the heap memory allocated by this canister.",
                )?;

                w.gauge_vec("cycle_balance", "Cycle balance of this canister.")?
                    .value(
                        &[("canister", "cketh-minter")],
                        ic_cdk::api::canister_cycle_balance() as f64,
                    )?;

                w.encode_gauge(
                    "cketh_minter_last_observed_block",
                    s.last_observed_block_number
                        .map(|n| n.as_f64())
                        .unwrap_or(0.0),
                    "The last Ethereum block the ckETH minter observed.",
                )?;

                w.encode_gauge(
                    "cketh_minter_latest_block_height",
                    s.latest_block_height.map(|n| n.as_f64()).unwrap_or(0.0),
                    "The latest Ethereum block height the ckETH minter observed for scheduling balance scans.",
                )?;

                for (id, scraping_state) in s.log_scrapings.iter() {
                    w.encode_gauge(
                        last_processed_block_metric_name(id),
                        scraping_state.last_scraped_block_number().as_f64(),
                        &format!(
                            "The last Ethereum block the ckETH minter checked for {id} deposits."
                        ),
                    )?;
                }

                w.encode_counter(
                    "cketh_minter_skipped_blocks",
                    s.skipped_blocks
                        .values()
                        .flat_map(|blocks| blocks.iter())
                        .count() as f64,
                    "Total count of Ethereum blocks that were skipped for deposits.",
                )?;

                w.gauge_vec(
                    "cketh_minter_accepted_deposits",
                    "The number of deposits the ckETH minter processed, by status.",
                )?
                .value(&[("status", "accepted")], s.minted_events.len() as f64)?
                .value(&[("status", "rejected")], s.invalid_events.len() as f64)?;

                w.encode_gauge(
                    "cketh_event_count",
                    storage::total_event_count() as f64,
                    "Total number of events in the event log.",
                )?;
                w.encode_gauge(
                    "cketh_minter_eth_balance",
                    s.eth_balance.eth_balance().as_f64(),
                    "Known amount of ETH on the minter's address",
                )?;
                let mut erc20_balances = w.gauge_vec(
                    "cketh_minter_erc20_balances",
                    "Known amount of ERC-20 on the minter's address",
                )?;
                for (token, balance) in s.erc20_balances_by_token_symbol().iter() {
                    erc20_balances = erc20_balances
                        .value(&[("erc20_token", &token.to_string())], balance.as_f64())?;
                }
                w.encode_gauge(
                    "cketh_minter_total_effective_tx_fees",
                    s.eth_balance.total_effective_tx_fees().as_f64(),
                    "Total amount of fees across all finalized transactions ckETH -> ETH",
                )?;
                w.encode_gauge(
                    "cketh_minter_total_unspent_tx_fees",
                    s.eth_balance.total_unspent_tx_fees().as_f64(),
                    "Total amount of unspent fees across all finalized transaction ckETH -> ETH",
                )?;

                let now_nanos = ic_cdk::api::time();
                w.encode_gauge(
                    "cketh_oldest_incomplete_eth_withdrawal_request_age_seconds",
                    age_seconds(
                        now_nanos,
                        s.withdrawal_transactions
                            .oldest_incomplete_request_timestamp(),
                    ),
                    "The age of the oldest incomplete ETH withdrawal request in seconds.",
                )?;

                w.gauge_vec(
                    "cketh_minter_unfinalized_requests",
                    "Requests the minter still owes a finalized transaction, by pipeline and stage.",
                )?
                .value(
                    &[("pipeline", "withdrawal"), ("stage", "queued")],
                    s.withdrawal_transactions.requests_len() as f64,
                )?
                .value(
                    &[("pipeline", "withdrawal"), ("stage", "unsent")],
                    s.withdrawal_transactions.created_tx_excluding_resubmissions_len() as f64,
                )?
                .value(
                    &[("pipeline", "withdrawal"), ("stage", "sent")],
                    s.withdrawal_transactions.sent_tx_nonces_len() as f64,
                )?
                .value(
                    &[("pipeline", "sweeper"), ("stage", "queued")],
                    s.automatic_deposits.queued_sweep_requests_len() as f64,
                )?
                .value(
                    &[("pipeline", "sweeper"), ("stage", "unsent")],
                    s.automatic_deposits.created_sweep_tx_excluding_resubmissions_len() as f64,
                )?
                .value(
                    &[("pipeline", "sweeper"), ("stage", "sent")],
                    s.automatic_deposits.sent_sweep_tx_nonces_len() as f64,
                )?;
                w.gauge_vec(
                    "cketh_minter_unfinalized_transactions",
                    "Transactions behind the sent stage, one per attempt including fee bumps.",
                )?
                .value(
                    &[("pipeline", "withdrawal")],
                    s.withdrawal_transactions.sent_tx_transactions_len() as f64,
                )?
                .value(
                    &[("pipeline", "sweeper")],
                    s.automatic_deposits.sent_sweep_tx_transactions_len() as f64,
                )?;

                w.encode_gauge(
                    "cketh_minter_stored_attestations",
                    s.automatic_deposits.attestations_len() as f64,
                    "Number of deposit address attestations the minter has signed and stored.",
                )?;

                w.encode_gauge(
                    "cketh_minter_stored_authorizations",
                    s.automatic_deposits.authorizations_len() as f64,
                    "Number of delegation authorizations the minter has signed and stored.",
                )?;

                let now = Timestamp::from_nanos(now_nanos);
                w.encode_gauge(
                    "cketh_minter_armed_deposits",
                    s.automatic_deposits.armed_len(now) as f64,
                    "Number of (account, asset) pairs currently armed and being scanned for a \
                     deposit.",
                )?;
                w.encode_gauge(
                    "cketh_minter_longest_armed_age_seconds",
                    s.automatic_deposits
                        .longest_armed_age(now)
                        .map(|age| age.as_secs() as f64)
                        .unwrap_or(0.0),
                    "Age of the oldest armed pair still waiting for a deposit to be detected; 0 if \
                     none is armed. For dashboards, not alerts: a pair armed and never funded \
                     keeps it near the scan window, which is ordinary user behaviour.",
                )?;
                w.encode_gauge(
                    "cketh_minter_queued_deposits",
                    s.automatic_deposits.sweep_len() as f64,
                    "Detected deposits waiting for a sweep to move them.",
                )?;
                w.counter_vec(
                    "cketh_minter_sweeps_finalized_total",
                    "Sweeps that finalized, by outcome. A failed sweep moved nothing and dropped \
                     every deposit it named, each of which has to be armed afresh.",
                )?
                .value(
                    &[("status", "success")],
                    s.automatic_deposits.successful_sweeps() as f64,
                )?
                .value(
                    &[("status", "failure")],
                    s.automatic_deposits.failed_sweeps() as f64,
                )?;
                w.encode_gauge(
                    "cketh_minter_unfinalized_sweep_age_seconds",
                    age_seconds(now_nanos, s.automatic_deposits.oldest_unfinalized_sweep()),
                    "Age of the oldest sweep awaiting finalization; 0 if none is outstanding.",
                )?;
                w.encode_counter(
                    "cketh_minter_balance_scan_candidates_total",
                    s.automatic_deposits.balance_scan_candidates() as f64,
                    "Deposits the balance scan found at or above their asset's minimum, i.e. that \
                     entered the sweep queue.",
                )?;
                w.counter_vec(
                    "cketh_minter_balance_scan_chunks_total",
                    "Balance-scan batches attempted, by outcome: `ok` returned balances, the \
                     others yielded none. Resets on upgrade.",
                )?
                .value(
                    &[("outcome", "ok")],
                    s.sweep_observations.balance_scan_chunks_read() as f64,
                )?
                .value(
                    &[("outcome", "eth_call_error")],
                    s.sweep_observations.balance_scan_call_errors() as f64,
                )?
                .value(
                    &[("outcome", "decode_error")],
                    s.sweep_observations.balance_scan_decode_errors() as f64,
                )?;
                let mut registrations = w.counter_vec(
                    "cketh_minter_deposit_registrations_total",
                    "Registration requests to deposit_eth and deposit_erc20, by asset kind and \
                     outcome: `armed` took a new watchlist slot, `existing` returned the status \
                     of a pair already armed or awaiting a sweep, the others were refused. Resets \
                     on upgrade.",
                )?;
                let mut counts: BTreeMap<_, u64> = REGISTRATION_ASSETS
                    .iter()
                    .flat_map(|asset| {
                        REGISTRATION_OUTCOMES
                            .iter()
                            .map(move |outcome| ((*asset, *outcome), 0))
                    })
                    .collect();
                counts.extend(&s.deposit_registrations);
                for ((asset, outcome), count) in counts {
                    registrations = registrations
                        .value(&[("asset", asset), ("outcome", outcome)], count as f64)?;
                }
                w.encode_gauge(
                    "cketh_minter_last_balance_scan_age_seconds",
                    s.sweep_observations
                        .last_balance_scan_age(now)
                        .map(|age| age.as_secs() as f64)
                        .unwrap_or(0.0),
                    "Time since the last balance scan completed, or since the minter last started \
                     if none has completed since.",
                )?;
                w.encode_gauge(
                    "cketh_minter_delegated_deposit_addresses",
                    s.automatic_deposits.delegation_nonces_len() as f64,
                    "Number of deposit addresses whose EIP-7702 delegation the minter has applied at least once.",
                )?;

                w.encode_counter(
                    "cketh_minter_sweeper_funding_cketh_burned_total",
                    s.sweeper_funding.cumulative_burned().as_f64(),
                    "Cumulative ckETH burned from the fee account to prepay sweep gas.",
                )?;
                w.encode_counter(
                    "cketh_minter_sweeper_funding_eth_spent_total",
                    s.sweeper_funding.cumulative_spent().as_f64(),
                    "Cumulative ETH debited from the minter's main address for sweeping.",
                )?;
                w.counter_vec(
                    "cketh_minter_sweeper_funding_finalized_total",
                    "Funding transactions that finalized, by outcome.",
                )?
                .value(
                    &[("status", "success")],
                    s.sweeper_funding.successful_fundings() as f64,
                )?
                .value(
                    &[("status", "failure")],
                    s.sweeper_funding.failed_fundings() as f64,
                )?;
                w.encode_gauge(
                    "cketh_minter_sweeper_funding_burned_not_yet_spent",
                    s.sweeper_funding.burned_not_yet_spent().as_f64(),
                    "ckETH burned for sweeping and not yet spent, i.e. how far burn runs ahead of \
                     spend. A funding that failed on chain leaves its whole undelivered amount \
                     here, so this jumps alongside a failure.",
                )?;
                w.encode_gauge(
                    "cketh_minter_sweeper_funding_gas_balance",
                    s.sweeper_funding.sweeper_balance_lower_bound().as_f64(),
                    "Prepaid sweep gas: a lower bound on the sweeper address' ETH balance, from the \
                     fundings the minter recorded as finalized.",
                )?;
                let funding_config = s.sweeper_funding_config();
                w.encode_gauge(
                    "cketh_minter_sweeper_funding_low_water_mark",
                    funding_config.low_water_mark.as_f64(),
                    "Balance below which the sweeper address is topped up.",
                )?;
                w.encode_gauge(
                    "cketh_minter_sweeper_funding_target",
                    funding_config.target.as_f64(),
                    "Balance the sweeper address is topped up to.",
                )?;
                w.encode_gauge(
                    "cketh_minter_sweeper_funding_in_flight_age_seconds",
                    age_seconds(
                        now_nanos,
                        s.withdrawal_transactions
                            .outstanding_sweeper_funding()
                            .and_then(|funding| funding.created_at),
                    ),
                    "Age of the sweeper funding awaiting finalization; 0 if none is outstanding.",
                )?;

                let withdrawal_pipeline = s.withdrawal_transactions.pipeline();
                let sweeper_pipeline = s.automatic_deposits.sweeper_pipeline();
                let receipt_fetch = [
                    ("withdrawal", withdrawal_pipeline.receipt_fetch().counters()),
                    ("sweeper", sweeper_pipeline.receipt_fetch().counters()),
                ];
                w.gauge_vec(
                    "cketh_minter_receipt_fetch_window",
                    "Maximum pipeline ids one finalization round fetches receipts for, per pipeline.",
                )?
                .value(
                    &[("pipeline", "withdrawal")],
                    withdrawal_pipeline.receipt_fetch().window() as f64,
                )?
                .value(
                    &[("pipeline", "sweeper")],
                    sweeper_pipeline.receipt_fetch().window() as f64,
                )?;
                w.gauge_vec(
                    "cketh_minter_receipt_fetch_rounds_since_chain_read",
                    "Consecutive rounds failing or skipping the finalized-count read, per pipeline.",
                )?
                .value(
                    &[("pipeline", "withdrawal")],
                    withdrawal_pipeline.receipt_fetch().rounds_since_chain_read() as f64,
                )?
                .value(
                    &[("pipeline", "sweeper")],
                    sweeper_pipeline.receipt_fetch().rounds_since_chain_read() as f64,
                )?;
                let mut receipt_lookups = w.counter_vec(
                    "cketh_minter_receipt_lookups_total",
                    "Transaction receipt lookups, by pipeline and outcome. Resets on upgrade.",
                )?;
                for (pipeline, counters) in receipt_fetch {
                    receipt_lookups = receipt_lookups
                        .value(
                            &[("pipeline", pipeline), ("outcome", "receipt")],
                            counters.receipts as f64,
                        )?
                        .value(
                            &[("pipeline", pipeline), ("outcome", "not_mined")],
                            counters.not_mined as f64,
                        )?
                        .value(
                            &[("pipeline", pipeline), ("outcome", "error")],
                            counters.failures as f64,
                        )?;
                }
                let mut abandoned_rounds = w.counter_vec(
                    "cketh_minter_receipt_fetch_abandoned_rounds_total",
                    "Rounds dropped because two receipts named the same id. Resets on upgrade.",
                )?;
                for (pipeline, counters) in receipt_fetch {
                    abandoned_rounds = abandoned_rounds
                        .value(&[("pipeline", pipeline)], counters.abandoned_rounds as f64)?;
                }
                w.encode_gauge(
                    "cketh_minter_last_max_fee_per_gas",
                    s.last_transaction_price_estimate
                        .clone()
                        .map(|(_, fee)| fee.estimate_max_fee_per_gas().as_f64())
                        .unwrap_or_default(),
                    "Last max fee per gas",
                )?;

                Ok(())
            })
        }

        match encode_metrics(&mut writer) {
            Ok(()) => HttpResponseBuilder::ok()
                .header("Content-Type", "text/plain; version=0.0.4")
                .header("Cache-Control", "no-store")
                .with_body_and_content_length(writer.into_inner())
                .build(),
            Err(err) => {
                HttpResponseBuilder::server_error(format!("Failed to encode metrics: {err}"))
                    .build()
            }
        }
    } else if req.path() == "/dashboard" {
        use askama::Template;

        let paging_parameters = match DashboardPaginationParameters::from_query_params(&req) {
            Ok(args) => args,
            Err(error) => {
                return HttpResponseBuilder::bad_request()
                    .with_body_and_content_length(error)
                    .build();
            }
        };
        let dashboard = read_state(|state| DashboardTemplate::from_state(state, paging_parameters));
        HttpResponseBuilder::ok()
            .header("Content-Type", "text/html; charset=utf-8")
            .with_body_and_content_length(dashboard.render().unwrap())
            .build()
    } else if req.path() == "/logs" {
        use ic_cketh_minter::logs::{Log, Priority, Sort};
        use std::str::FromStr;

        let max_skip_timestamp = match req.raw_query_param("time") {
            Some(arg) => match u64::from_str(arg) {
                Ok(value) => value,
                Err(_) => {
                    return HttpResponseBuilder::bad_request()
                        .with_body_and_content_length("failed to parse the 'time' parameter")
                        .build();
                }
            },
            None => 0,
        };

        let mut log: Log = Default::default();

        match req.raw_query_param("priority") {
            Some(priority_str) => match Priority::from_str(priority_str) {
                Ok(priority) => match priority {
                    Priority::Info => log.push_logs(Priority::Info),
                    Priority::TraceHttp => log.push_logs(Priority::TraceHttp),
                    Priority::Debug => log.push_logs(Priority::Debug),
                },
                Err(_) => log.push_all(),
            },
            None => log.push_all(),
        }

        log.entries
            .retain(|entry| entry.timestamp >= max_skip_timestamp);

        fn ordering_from_query_params(sort: Option<&str>, max_skip_timestamp: u64) -> Sort {
            match sort {
                Some(ord_str) => match Sort::from_str(ord_str) {
                    Ok(order) => order,
                    Err(_) => {
                        if max_skip_timestamp == 0 {
                            Sort::Ascending
                        } else {
                            Sort::Descending
                        }
                    }
                },
                None => {
                    if max_skip_timestamp == 0 {
                        Sort::Ascending
                    } else {
                        Sort::Descending
                    }
                }
            }
        }

        log.sort_logs(ordering_from_query_params(
            req.raw_query_param("sort"),
            max_skip_timestamp,
        ));

        const MAX_BODY_SIZE: usize = 2_000_000;
        HttpResponseBuilder::ok()
            .header("Content-Type", "application/json; charset=utf-8")
            .with_body_and_content_length(log.serialize_logs(MAX_BODY_SIZE))
            .build()
    } else {
        HttpResponseBuilder::not_found().build()
    }
}

#[cfg(feature = "debug_checks")]
#[query]
fn check_audit_log() {
    use ic_cketh_minter::state::audit::replay_events;

    emit_preupgrade_events();

    read_state(|s| {
        replay_events()
            .is_equivalent_to(s)
            .expect("replaying the audit log should produce an equivalent state")
    })
}

/// Returns the amount of heap memory in bytes that has been allocated.
#[cfg(target_arch = "wasm32")]
pub fn heap_memory_size_bytes() -> usize {
    const WASM_PAGE_SIZE_BYTES: usize = 65536;
    core::arch::wasm32::memory_size(0) * WASM_PAGE_SIZE_BYTES
}

#[cfg(not(any(target_arch = "wasm32")))]
pub fn heap_memory_size_bytes() -> usize {
    0
}

fn main() {}

/// Checks the real candid interface against the one declared in the did file
#[test]
fn check_candid_interface_compatibility() {
    fn source_to_str(source: &candid_parser::utils::CandidSource) -> String {
        match source {
            candid_parser::utils::CandidSource::File(f) => {
                std::fs::read_to_string(f).unwrap_or_else(|_| "".to_string())
            }
            candid_parser::utils::CandidSource::Text(t) => t.to_string(),
        }
    }

    fn check_service_equal(
        new_name: &str,
        new: candid_parser::utils::CandidSource,
        old_name: &str,
        old: candid_parser::utils::CandidSource,
    ) {
        let new_str = source_to_str(&new);
        let old_str = source_to_str(&old);
        match candid_parser::utils::service_equal(new, old) {
            Ok(_) => {}
            Err(e) => {
                eprintln!(
                    "{new_name} is not compatible with {old_name}!\n\n\
            {new_name}:\n\
            {new_str}\n\n\
            {old_name}:\n\
            {old_str}\n"
                );
                panic!("{e:?}");
            }
        }
    }

    candid::export_service!();

    let new_interface = __export_service();

    // check the public interface against the actual one
    let old_interface = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("cketh_minter.did");

    check_service_equal(
        "actual ledger candid interface",
        candid_parser::utils::CandidSource::Text(&new_interface),
        "declared candid interface in cketh_minter.did file",
        candid_parser::utils::CandidSource::File(old_interface.as_path()),
    );
}
