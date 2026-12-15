use crate::events::MinterEventAssert;
use crate::mock::{JsonRpcMethod, MockJsonRpcProviders, MockJsonRpcProvidersBuilder};
use crate::response::{
    block_response, decode_transaction, empty_logs, encode_transaction, fee_history,
    hash_transaction, minter_address, recover_signer, send_raw_transaction_response,
    transaction_count_response, transaction_receipt,
};
use crate::{
    CkEthSetup, DEFAULT_DEPOSIT_BLOCK_HASH, DEFAULT_DEPOSIT_BLOCK_NUMBER,
    DEFAULT_DEPOSIT_FROM_ADDRESS, DEFAULT_DEPOSIT_LOG_INDEX, DEFAULT_DEPOSIT_TRANSACTION_HASH,
    DEFAULT_DEPOSIT_TRANSACTION_INDEX, DEFAULT_PRINCIPAL_ID, DEFAULT_USER_SUBACCOUNT,
    EFFECTIVE_GAS_PRICE, EXPECTED_BALANCE, GAS_USED, JsonRpcProvider,
    LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL, MINTER_ADDRESS, RECEIVED_ETH_EVENT_TOPIC,
    RECEIVED_ETH_OR_ERC20_WITH_SUBACCOUNT_EVENT_TOPIC, assert_reply,
    format_ethereum_address_to_eip_55,
};
use candid::{Decode, Encode, Nat, Principal};
use ic_base_types::PrincipalId;
use ic_cketh_minter::endpoints::ckerc20::RetrieveErc20Request;
use ic_cketh_minter::endpoints::events::{Event, EventPayload, EventSource};
use ic_cketh_minter::endpoints::{
    EthTransaction, RetrieveEthRequest, RetrieveEthStatus, TxFinalizedStatus, WithdrawalError,
    WithdrawalSearchParameter, WithdrawalStatus,
};
use ic_cketh_minter::{
    PROCESS_ETH_RETRIEVE_TRANSACTIONS_INTERVAL, PROCESS_ETH_RETRIEVE_TRANSACTIONS_RETRY_INTERVAL,
    SCRAPING_ETH_LOGS_INTERVAL,
};
use ic_ethereum_types::Address;
use icrc_ledger_types::icrc1::account::Account;
use icrc_ledger_types::icrc2::approve::ApproveError;
use icrc_ledger_types::icrc3::transactions::{Burn, Mint, Transaction as LedgerTransaction};
use num_traits::ToPrimitive;
use pocket_ic::PocketIc;
use pocket_ic::common::rest::RawMessageId;
use serde_json::json;
use std::convert::identity;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepositParams {
    CkEth(DepositCkEthParams),
    CkEthWithSubaccount(DepositCkEthWithSubaccountParams),
}

impl Default for DepositParams {
    fn default() -> Self {
        Self::CkEth(DepositCkEthParams::default())
    }
}

impl DepositParams {
    pub fn from_address(&self) -> &Address {
        match self {
            Self::CkEth(params) => &params.from_address,
            Self::CkEthWithSubaccount(params) => &params.from_address,
        }
    }

    pub fn recipient(&self) -> Account {
        match self {
            Self::CkEth(params) => Account {
                owner: params.recipient,
                subaccount: None,
            },
            Self::CkEthWithSubaccount(params) => Account {
                owner: params.recipient,
                subaccount: params.recipient_subaccount,
            },
        }
    }

    pub fn amount(&self) -> u64 {
        match self {
            Self::CkEth(params) => params.amount,
            Self::CkEthWithSubaccount(params) => params.amount,
        }
    }

    pub fn transaction_data(&self) -> &DepositTransactionData {
        match self {
            Self::CkEth(params) => &params.transaction_data,
            Self::CkEthWithSubaccount(params) => &params.transaction_data,
        }
    }

    pub fn to_log_entry(&self) -> alloy_rpc_types_eth::Log {
        match self {
            Self::CkEth(params) => params.to_log_entry(),
            Self::CkEthWithSubaccount(params) => params.to_log_entry(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositCkEthParams {
    pub from_address: Address,
    pub recipient: Principal,
    pub amount: u64,
    pub transaction_data: DepositTransactionData,
}

impl Default for DepositCkEthParams {
    fn default() -> Self {
        Self {
            from_address: DEFAULT_DEPOSIT_FROM_ADDRESS.parse().unwrap(),
            recipient: PrincipalId::new_user_test_id(DEFAULT_PRINCIPAL_ID).into(),
            amount: EXPECTED_BALANCE,
            transaction_data: DepositTransactionData::default(),
        }
    }
}

impl DepositCkEthParams {
    pub fn to_log_entry(&self) -> alloy_rpc_types_eth::Log {
        let amount_hex = format!("0x{:0>64x}", self.amount);
        let topics = vec![
            RECEIVED_ETH_EVENT_TOPIC.to_string(),
            format!(
                "0x000000000000000000000000{}",
                hex::encode(self.from_address.as_ref())
            ),
            encode_principal(self.recipient),
        ];

        let json_value = json!({
            "address": "0xb44b5e756a894775fc32eddf3314bb1b1944dc34",
            "blockHash": self.transaction_data.block_hash,
            "blockNumber": format!("0x{:x}", self.transaction_data.block_number),
            "data": amount_hex,
            "logIndex": format!("0x{:x}", self.transaction_data.log_index),
            "removed": false,
            "topics": topics,
            "transactionHash": self.transaction_data.transaction_hash,
            "transactionIndex": format!("0x{:x}", self.transaction_data.transaction_index),
        });
        serde_json::from_value(json_value).expect("BUG: invalid log entry")
    }
}

impl From<DepositCkEthParams> for DepositParams {
    fn from(params: DepositCkEthParams) -> Self {
        Self::CkEth(params)
    }
}

/// Metadata associated with a deposit transaction that is not decided by the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositTransactionData {
    pub block_number: u64,
    pub block_hash: String,
    pub log_index: u64,
    pub transaction_hash: String,
    pub transaction_index: u64,
}

impl Default for DepositTransactionData {
    fn default() -> Self {
        Self {
            block_number: DEFAULT_DEPOSIT_BLOCK_NUMBER,
            block_hash: DEFAULT_DEPOSIT_BLOCK_HASH.to_string(),
            log_index: DEFAULT_DEPOSIT_LOG_INDEX,
            transaction_hash: DEFAULT_DEPOSIT_TRANSACTION_HASH.to_string(),
            transaction_index: DEFAULT_DEPOSIT_TRANSACTION_INDEX,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositCkEthWithSubaccountParams {
    pub from_address: Address,
    pub recipient: Principal,
    pub recipient_subaccount: Option<[u8; 32]>,
    pub amount: u64,
    pub transaction_data: DepositTransactionData,
}

impl Default for DepositCkEthWithSubaccountParams {
    fn default() -> Self {
        Self {
            from_address: DEFAULT_DEPOSIT_FROM_ADDRESS.parse().unwrap(),
            recipient: PrincipalId::new_user_test_id(DEFAULT_PRINCIPAL_ID).into(),
            recipient_subaccount: Some(DEFAULT_USER_SUBACCOUNT),
            amount: EXPECTED_BALANCE,
            transaction_data: DepositTransactionData::default(),
        }
    }
}

impl DepositCkEthWithSubaccountParams {
    pub fn to_log_entry(&self) -> alloy_rpc_types_eth::Log {
        let data = {
            let amount_hex = format!("{:0>64x}", self.amount);
            assert_eq!(amount_hex.len(), 64);
            let subaccount = hex::encode(self.recipient_subaccount.unwrap_or([0; 32]));
            assert_eq!(amount_hex.len(), 64);
            format!("0x{amount_hex}{subaccount}")
        };

        let topics = vec![
            RECEIVED_ETH_OR_ERC20_WITH_SUBACCOUNT_EVENT_TOPIC.to_string(),
            "0x0000000000000000000000000000000000000000000000000000000000000000".to_string(), //erc20Address is set to 0
            format!(
                "0x000000000000000000000000{}",
                hex::encode(self.from_address.as_ref())
            ),
            encode_principal(self.recipient),
        ];

        let json_value = json!({
            "address": "0xb44b5e756a894775fc32eddf3314bb1b1944dc34",
            "blockHash": self.transaction_data.block_hash,
            "blockNumber": format!("0x{:x}", self.transaction_data.block_number),
            "data": data,
            "logIndex": format!("0x{:x}", self.transaction_data.log_index),
            "removed": false,
            "topics": topics,
            "transactionHash": self.transaction_data.transaction_hash,
            "transactionIndex": format!("0x{:x}", self.transaction_data.transaction_index),
        });
        serde_json::from_value(json_value).expect("BUG: invalid log entry")
    }
}

impl From<DepositCkEthWithSubaccountParams> for DepositParams {
    fn from(value: DepositCkEthWithSubaccountParams) -> Self {
        Self::CkEthWithSubaccount(value)
    }
}

pub struct DepositFlow {
    pub(crate) setup: CkEthSetup,
    pub(crate) params: DepositParams,
    override_rpc_eth_get_block_by_number:
        Box<dyn FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder>,
    override_rpc_eth_get_logs:
        Box<dyn FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder>,
}

impl DepositFlow {
    pub fn new<T: Into<DepositParams>>(setup: CkEthSetup, params: T) -> Self {
        Self {
            setup,
            params: params.into(),
            override_rpc_eth_get_block_by_number: Box::new(identity),
            override_rpc_eth_get_logs: Box::new(identity),
        }
    }

    pub fn with_mock_eth_get_block_by_number<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder + 'static,
    >(
        mut self,
        override_mock: F,
    ) -> Self {
        self.override_rpc_eth_get_block_by_number = Box::new(override_mock);
        self
    }

    pub fn with_mock_eth_get_logs<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder + 'static,
    >(
        mut self,
        override_mock: F,
    ) -> Self {
        self.override_rpc_eth_get_logs = Box::new(override_mock);
        self
    }

    pub fn expect_mint(mut self) -> CkEthSetup {
        let recipient = self.params.recipient();
        let balance_before = self.setup.balance_of(recipient);
        self.handle_deposit();
        let balance_after: Nat = self.updated_balance(&balance_before);
        assert_eq!(balance_after - balance_before, self.params.amount());

        self.setup.check_audit_log();

        let events = self.setup.get_all_events();
        let tx_data = self.params.transaction_data();
        assert_contains_unique_event(
            &events,
            EventPayload::AcceptedDeposit {
                transaction_hash: tx_data.transaction_hash.to_string(),
                block_number: Nat::from(tx_data.block_number),
                log_index: Nat::from(tx_data.log_index),
                from_address: format_ethereum_address_to_eip_55(
                    &self.params.from_address().to_string(),
                ),
                value: Nat::from(self.params.amount()),
                principal: recipient.owner,
                subaccount: recipient.subaccount,
            },
        );
        assert_contains_unique_event(
            &events,
            EventPayload::MintedCkEth {
                event_source: EventSource {
                    transaction_hash: tx_data.transaction_hash.clone(),
                    log_index: Nat::from(tx_data.log_index),
                },
                mint_block_index: Nat::from(0_u8),
            },
        );
        self.setup
    }

    fn updated_balance(&self, balance_before: &Nat) -> Nat {
        let mut current_balance = balance_before.clone();
        for _ in 0..10 {
            self.setup.advance_time(Duration::from_secs(1));
            self.setup.env.tick();
            current_balance = self.setup.balance_of(self.params.recipient());
            if &current_balance != balance_before {
                break;
            }
        }
        current_balance
    }

    pub fn expect_no_mint(mut self) -> CkEthSetup {
        let balance_before = self.setup.balance_of(self.params.recipient());
        self.handle_deposit();
        let balance_after: Nat = self.updated_balance(&balance_before);
        assert_eq!(balance_before, balance_after);
        self.setup
    }

    fn handle_deposit(&mut self) {
        let max_eth_logs_block_range = self.setup.max_logs_block_range();
        let latest_finalized_block =
            LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1 + max_eth_logs_block_range;
        self.setup.advance_time(SCRAPING_ETH_LOGS_INTERVAL);

        let default_get_block_by_number =
            MockJsonRpcProviders::when(JsonRpcMethod::EthGetBlockByNumber)
                .with_request_params(json!(["finalized", false]))
                .respond_for_all_with(block_response(latest_finalized_block));
        (self.override_rpc_eth_get_block_by_number)(default_get_block_by_number)
            .build()
            .expect_rpc_calls(&self.setup);

        self.setup.advance_time(SCRAPING_ETH_LOGS_INTERVAL);

        match &self.params {
            DepositParams::CkEth(_) => {
                // 1st scrape for ckETH deposit without subaccount
                let default_eth_get_logs = MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
                    .respond_for_all_with(vec![self.params.to_log_entry()]);
                (self.override_rpc_eth_get_logs)(default_eth_get_logs)
                    .build()
                    .expect_rpc_calls(&self.setup);
            }
            DepositParams::CkEthWithSubaccount(_) => {
                // 1st scrape for ckETH deposit without subaccount
                MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
                    .respond_for_all_with(empty_logs())
                    .build()
                    .expect_rpc_calls(&self.setup);

                // 2nd scrape for ckERC20 deposit: NOP since no ERC-20
                // 3rd scrape: ckETH deposit with subaccount
                let default_eth_get_logs = MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
                    .respond_for_all_with(vec![self.params.to_log_entry()]);
                (self.override_rpc_eth_get_logs)(default_eth_get_logs)
                    .build()
                    .expect_rpc_calls(&self.setup);
            }
        }
    }
}

pub struct LedgerTransactionAssert<T> {
    pub(crate) setup: T,
    pub(crate) ledger_transaction: LedgerTransaction,
}

impl<T> LedgerTransactionAssert<T> {
    pub fn expect_mint(self, expected: Mint) -> T {
        assert_eq!(self.ledger_transaction.kind, "mint");
        assert_eq!(self.ledger_transaction.mint, Some(expected));
        assert_eq!(self.ledger_transaction.burn, None);
        assert_eq!(self.ledger_transaction.transfer, None);
        assert_eq!(self.ledger_transaction.approve, None);
        // we ignore timestamp
        self.setup
    }

    pub fn expect_burn(self, expected: Burn) -> T {
        assert_eq!(self.ledger_transaction.kind, "burn");
        assert_eq!(self.ledger_transaction.mint, None);
        assert_eq!(self.ledger_transaction.burn, Some(expected));
        assert_eq!(self.ledger_transaction.transfer, None);
        assert_eq!(self.ledger_transaction.approve, None);
        // we ignore timestamp
        self.setup
    }
}

pub fn call_ledger_id_get_transaction<T: Into<Nat>>(
    env: &PocketIc,
    ledger_id: Principal,
    ledger_index: T,
) -> LedgerTransaction {
    use icrc_ledger_types::icrc3::transactions::{GetTransactionsRequest, GetTransactionsResponse};

    let request = GetTransactionsRequest {
        start: ledger_index.into(),
        length: 1_u8.into(),
    };
    let mut response = Decode!(
        &assert_reply(env.query_call(
            ledger_id,
            Principal::anonymous(),
            "get_transactions",
            Encode!(&request).unwrap()
        )),
        GetTransactionsResponse
    )
    .unwrap();
    assert_eq!(
        response.transactions.len(),
        1,
        "Expected exactly one transaction but got {:?}",
        response.transactions
    );
    response.transactions.pop().unwrap()
}

pub struct ApprovalFlow {
    pub(crate) setup: CkEthSetup,
    pub(crate) approval_response: Result<Nat, ApproveError>,
}

impl ApprovalFlow {
    pub fn expect_error(self, error: ApproveError) -> CkEthSetup {
        assert_eq!(
            self.approval_response,
            Err(error),
            "BUG: unexpected result during approval"
        );
        self.setup
    }

    pub fn expect_ok(self, ledger_approval_id: u64) -> CkEthSetup {
        assert_eq!(
            self.approval_response,
            Ok(Nat::from(ledger_approval_id)),
            "BUG: unexpected result during approval"
        );
        self.setup
    }
}

pub struct WithdrawalFlow {
    pub(crate) setup: CkEthSetup,
    pub(crate) message_id: RawMessageId,
}

impl WithdrawalFlow {
    pub fn expect_withdrawal_request_accepted(
        self,
    ) -> ProcessWithdrawal<CkEthSetup, RetrieveEthRequest> {
        let response = self
            .minter_response()
            .expect("BUG: unexpected error from minter during withdrawal");
        ProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: response,
        }
    }

    pub fn expect_error(self, error: WithdrawalError) -> CkEthSetup {
        assert_eq!(
            self.minter_response(),
            Err(error),
            "BUG: unexpected result during withdrawal"
        );
        self.setup
    }

    fn minter_response(&self) -> Result<RetrieveEthRequest, WithdrawalError> {
        Decode!(
            &assert_reply(self.setup.env.await_call(self.message_id.clone())),
            Result<RetrieveEthRequest, WithdrawalError>
        )
        .unwrap()
    }
}

pub trait HasWithdrawalId {
    /// Whether the minter refreshes its gas fee estimate while accepting the request. Processing
    /// starts as soon as the request is accepted, so it then reuses that estimate.
    const REFRESHES_GAS_FEE_ESTIMATE: bool;

    fn withdrawal_id(&self) -> &Nat;
}

impl HasWithdrawalId for RetrieveEthRequest {
    const REFRESHES_GAS_FEE_ESTIMATE: bool = false;

    fn withdrawal_id(&self) -> &Nat {
        &self.block_index
    }
}

impl HasWithdrawalId for RetrieveErc20Request {
    const REFRESHES_GAS_FEE_ESTIMATE: bool = true;

    fn withdrawal_id(&self) -> &Nat {
        &self.cketh_block_index
    }
}

pub struct ProcessWithdrawal<T, Req> {
    pub setup: T,
    pub withdrawal_request: Req,
}

pub struct ProcessWithdrawalParams {
    pub override_rpc_eth_fee_history:
        Box<dyn FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder>,
    pub override_rpc_latest_eth_get_transaction_count:
        Box<dyn FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder>,
    pub override_rpc_eth_send_raw_transaction:
        Box<dyn FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder>,
    pub override_rpc_finalized_eth_get_transaction_count:
        Box<dyn FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder>,
    pub override_rpc_eth_get_transaction_receipt:
        Box<dyn FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder>,
}

impl Default for ProcessWithdrawalParams {
    fn default() -> Self {
        Self {
            override_rpc_eth_fee_history: Box::new(identity),
            override_rpc_latest_eth_get_transaction_count: Box::new(identity),
            override_rpc_eth_send_raw_transaction: Box::new(identity),
            override_rpc_finalized_eth_get_transaction_count: Box::new(identity),
            override_rpc_eth_get_transaction_receipt: Box::new(identity),
        }
    }
}

impl ProcessWithdrawalParams {
    pub fn with_mock_eth_get_transaction_receipt<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder + 'static,
    >(
        mut self,
        override_mock: F,
    ) -> Self {
        self.override_rpc_eth_get_transaction_receipt = Box::new(override_mock);
        self
    }

    pub fn with_failed_transaction_receipt(self) -> Self {
        self.with_mock_eth_get_transaction_receipt(move |mock| {
            mock.modify_response_for_all(
                &mut |receipt: &mut alloy_rpc_types_eth::TransactionReceipt| {
                    set_transaction_failed(receipt)
                },
            )
        })
    }

    pub fn with_inconsistent_transaction_receipt(self) -> Self {
        self.with_mock_eth_get_transaction_receipt(move |mock| {
            mock.modify_response(
                JsonRpcProvider::Provider1,
                &mut |response: &mut alloy_rpc_types_eth::TransactionReceipt| {
                    set_transaction_failed(response)
                },
            )
            .modify_response(
                JsonRpcProvider::Provider4,
                &mut |response: &mut alloy_rpc_types_eth::TransactionReceipt| {
                    set_transaction_failed(response)
                },
            )
            .modify_response(
                JsonRpcProvider::Provider2,
                &mut |response: &mut alloy_rpc_types_eth::TransactionReceipt| {
                    set_transaction_succeeded(response)
                },
            )
        })
    }

    pub fn with_mock_eth_fee_history<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder + 'static,
    >(
        mut self,
        override_mock: F,
    ) -> Self {
        self.override_rpc_eth_fee_history = Box::new(override_mock);
        self
    }
}

impl<T: AsRef<CkEthSetup>, Req: HasWithdrawalId> ProcessWithdrawal<T, Req> {
    pub fn withdrawal_id(&self) -> &Nat {
        self.withdrawal_request.withdrawal_id()
    }

    fn assert_retrieve_eth_status(&self, status: RetrieveEthStatus) {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_id()),
            status,
            "BUG: unexpected retrieve_eth_status while processing withdrawal"
        );
    }

    fn assert_withdrawal_status(&self, withdrawal_status: WithdrawalStatus) {
        assert_eq!(
            self.setup
                .as_ref()
                .withdrawal_status(&WithdrawalSearchParameter::ByWithdrawalId(
                    self.withdrawal_request.withdrawal_id().0.to_u64().unwrap()
                ))
                .into_iter()
                .map(|x| x.status)
                .collect::<Vec<_>>(),
            vec![withdrawal_status],
            "BUG: unexpected withdrawal_status while processing withdrawal"
        );
    }

    /// Lets the gas fee estimate that the minter refreshed while accepting the request expire
    /// before the minter starts processing the request, so that processing has to refresh it
    /// again. Processing is scheduled with a timer, which cannot fire in the round that set it.
    pub fn expire_gas_fee_estimate(self) -> Self {
        self.setup
            .as_ref()
            .env
            .advance_time(Duration::from_secs(60));
        self
    }

    /// The minter starts processing a withdrawal request as soon as it is accepted, so there is no
    /// need to advance time to the next periodic run.
    pub fn start_processing_withdrawals(self) -> FeeHistoryProcessWithdrawal<T, Req> {
        self.assert_retrieve_eth_status(RetrieveEthStatus::Pending);
        self.assert_withdrawal_status(WithdrawalStatus::Pending);
        FeeHistoryProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: self.withdrawal_request,
        }
    }

    pub fn retry_processing_withdrawals(self) -> FeeHistoryProcessWithdrawal<T, Req> {
        self.setup
            .as_ref()
            .env
            .advance_time(PROCESS_ETH_RETRIEVE_TRANSACTIONS_RETRY_INTERVAL);
        FeeHistoryProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: self.withdrawal_request,
        }
    }

    pub fn wait_and_validate_withdrawal(
        self,
        params: ProcessWithdrawalParams,
    ) -> TransactionReceiptProcessWithdrawal<T, Req> {
        self.start_processing_withdrawals()
            .retrieve_fee_history_unless_refreshed(params.override_rpc_eth_fee_history)
            .expect_status(RetrieveEthStatus::Pending, WithdrawalStatus::Pending)
            .retrieve_latest_transaction_count(params.override_rpc_latest_eth_get_transaction_count)
            .expect_status(RetrieveEthStatus::TxCreated)
            .send_raw_transaction(params.override_rpc_eth_send_raw_transaction)
            .expect_status_sent()
            .retrieve_finalized_transaction_count(
                params.override_rpc_finalized_eth_get_transaction_count,
            )
            .expect_finalized_transaction()
            .retrieve_transaction_receipt(params.override_rpc_eth_get_transaction_receipt)
    }

    pub fn process_withdrawal_with_resubmission_and_same_price(
        self,
        tx: alloy_consensus::TxEip1559,
        tx_sig: alloy_primitives::Signature,
    ) -> T {
        let sent_tx = encode_transaction(tx.clone(), tx_sig);
        let transaction = EthTransaction {
            transaction_hash: format!("{:?}", hash_transaction(tx, tx_sig)),
        };
        self.start_processing_withdrawals()
            .retrieve_fee_history_unless_refreshed(identity)
            .expect_status(RetrieveEthStatus::Pending, WithdrawalStatus::Pending)
            .retrieve_latest_transaction_count(identity)
            .expect_status(RetrieveEthStatus::TxCreated)
            .send_raw_transaction_expecting(&sent_tx)
            .expect_status_sent()
            .retrieve_finalized_transaction_count(|mock| {
                mock.modify_response_for_all(&mut |count: &mut String| {
                    *count = transaction_count_response(0)
                })
            })
            .expect_pending_transaction()
            .retry_processing_withdrawals()
            .retrieve_fee_history(identity)
            .expect_status(
                RetrieveEthStatus::TxSent(transaction.clone()),
                WithdrawalStatus::TxSent(transaction.clone()),
            )
            .retrieve_latest_transaction_count(|mock| {
                mock.modify_response_for_all(&mut |count: &mut String| {
                    *count = transaction_count_response(0)
                })
            })
            .expect_status(RetrieveEthStatus::TxSent(transaction.clone()))
            .send_raw_transaction_expecting(&sent_tx)
            .expect_status_sent()
            .retrieve_finalized_transaction_count(|mock| {
                mock.modify_response_for_all(&mut |count: &mut String| {
                    *count = transaction_count_response(1)
                })
            })
            .expect_finalized_transaction()
            .retrieve_transaction_receipt(identity)
            .expect_finalized_status(TxFinalizedStatus::Success {
                transaction_hash: transaction.transaction_hash.clone(),
                effective_transaction_fee: Some((GAS_USED * EFFECTIVE_GAS_PRICE).into()),
            })
    }

    pub fn process_withdrawal_with_resubmission_and_increased_price<
        F: FnMut(&mut alloy_rpc_types_eth::FeeHistory),
    >(
        self,
        first_tx: alloy_consensus::TxEip1559,
        first_tx_sig: alloy_primitives::Signature,
        change_fee_history: &mut F,
        resubmitted_tx: alloy_consensus::TxEip1559,
        resubmitted_tx_sig: alloy_primitives::Signature,
    ) -> T {
        let first_sent_tx = encode_transaction(first_tx.clone(), first_tx_sig);
        let first_tx_hash = hash_transaction(first_tx.clone(), first_tx_sig);
        let transaction = EthTransaction {
            transaction_hash: format!("{first_tx_hash:?}"),
        };
        let resubmitted_sent_tx = encode_transaction(resubmitted_tx.clone(), resubmitted_tx_sig);
        let resubmitted_tx_hash = hash_transaction(resubmitted_tx, resubmitted_tx_sig);
        let resubmitted_transaction = EthTransaction {
            transaction_hash: format!("{resubmitted_tx_hash:?}"),
        };

        self.start_processing_withdrawals()
            .retrieve_fee_history_unless_refreshed(identity)
            .expect_status(RetrieveEthStatus::Pending, WithdrawalStatus::Pending)
            .retrieve_latest_transaction_count(identity)
            .expect_status(RetrieveEthStatus::TxCreated)
            .send_raw_transaction_expecting(&first_sent_tx)
            .expect_status_sent()
            .retrieve_finalized_transaction_count(|mock| {
                mock.modify_response_for_all(&mut |count: &mut String| {
                    *count = transaction_count_response(0)
                })
            })
            .expect_pending_transaction()
            .retry_processing_withdrawals()
            .retrieve_fee_history(|mock| mock.modify_response_for_all(change_fee_history))
            .expect_status(
                RetrieveEthStatus::TxSent(transaction.clone()),
                WithdrawalStatus::TxSent(transaction),
            )
            .retrieve_latest_transaction_count(|mock| {
                mock.modify_response_for_all(&mut |count: &mut String| {
                    *count = transaction_count_response(0)
                })
            })
            .expect_status(RetrieveEthStatus::TxCreated)
            .send_raw_transaction_expecting(&resubmitted_sent_tx)
            .expect_status_sent()
            .retrieve_finalized_transaction_count(|mock| {
                mock.modify_response_for_all(&mut |count: &mut String| {
                    *count = transaction_count_response(1)
                })
            })
            .expect_finalized_transaction()
            .retrieve_transaction_receipt(|mock| {
                mock.with_request_params(json!([first_tx_hash]))
                    .respond_for_all_with(serde_json::Value::Null)
            })
            .retrieve_transaction_receipt(|mock| {
                mock.with_request_params(json!([resubmitted_tx_hash]))
                    .respond_for_all_with(transaction_receipt(format!("{resubmitted_tx_hash:?}")))
            })
            .expect_finalized_status(TxFinalizedStatus::Success {
                transaction_hash: resubmitted_transaction.transaction_hash.clone(),
                effective_transaction_fee: Some((GAS_USED * EFFECTIVE_GAS_PRICE).into()),
            })
    }
}

pub struct FeeHistoryProcessWithdrawal<T, Req> {
    setup: T,
    withdrawal_request: Req,
}

impl<T: AsRef<CkEthSetup>, Req: HasWithdrawalId> FeeHistoryProcessWithdrawal<T, Req> {
    pub fn retrieve_fee_history<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder,
    >(
        self,
        mut override_mock: F,
    ) -> Self {
        let default_eth_fee_history = MockJsonRpcProviders::when(JsonRpcMethod::EthFeeHistory)
            .respond_for_all_with(fee_history());
        (override_mock)(default_eth_fee_history)
            .build()
            .expect_rpc_calls(&self.setup);
        self
    }

    /// A run that fails to refresh the gas fee estimate stops without scheduling a retry: the
    /// request is processed again by the next periodic run.
    pub fn wait_for_next_periodic_run(self) -> Self {
        self.setup
            .as_ref()
            .advance_time(PROCESS_ETH_RETRIEVE_TRANSACTIONS_INTERVAL);
        self
    }

    /// Like [`Self::retrieve_fee_history`], unless the minter refreshed its gas fee estimate
    /// while accepting the request, in which case it does not fetch the fee history again.
    fn retrieve_fee_history_unless_refreshed<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder,
    >(
        self,
        override_mock: F,
    ) -> Self {
        if Req::REFRESHES_GAS_FEE_ESTIMATE {
            return self;
        }
        self.retrieve_fee_history(override_mock)
    }

    pub fn expect_status(
        self,
        retrieve_eth_status: RetrieveEthStatus,
        withdrawal_status: WithdrawalStatus,
    ) -> LatestTransactionCountProcessWithdrawal<T, Req> {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_request.withdrawal_id()),
            retrieve_eth_status,
        );
        assert_eq!(
            self.setup
                .as_ref()
                .withdrawal_status(&WithdrawalSearchParameter::ByWithdrawalId(
                    self.withdrawal_request.withdrawal_id().0.to_u64().unwrap()
                ))
                .into_iter()
                .map(|x| x.status)
                .collect::<Vec<_>>(),
            vec![withdrawal_status],
        );
        LatestTransactionCountProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: self.withdrawal_request,
        }
    }
}

pub struct LatestTransactionCountProcessWithdrawal<T, Req> {
    setup: T,
    withdrawal_request: Req,
}

impl<T: AsRef<CkEthSetup>, Req: HasWithdrawalId> LatestTransactionCountProcessWithdrawal<T, Req> {
    pub fn retrieve_latest_transaction_count<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder,
    >(
        self,
        mut override_mock: F,
    ) -> Self {
        let default_eth_get_latest_transaction_count =
            MockJsonRpcProviders::when(JsonRpcMethod::EthGetTransactionCount)
                .respond_for_all_with(transaction_count_response(0))
                .with_request_params(json!([MINTER_ADDRESS, "latest"]));
        (override_mock)(default_eth_get_latest_transaction_count)
            .build()
            .expect_rpc_calls(&self.setup);
        self.setup.as_ref().env.tick();
        self
    }

    pub fn expect_status(
        self,
        status: RetrieveEthStatus,
    ) -> SendRawTransactionProcessWithdrawal<T, Req> {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_request.withdrawal_id()),
            status,
            "BUG: unexpected status while processing withdrawal"
        );
        SendRawTransactionProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: self.withdrawal_request,
        }
    }
}

pub struct SendRawTransactionProcessWithdrawal<T, Req> {
    setup: T,
    withdrawal_request: Req,
}

impl<T: AsRef<CkEthSetup>, Req: HasWithdrawalId> SendRawTransactionProcessWithdrawal<T, Req> {
    pub fn send_raw_transaction<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder,
    >(
        self,
        mut override_mock: F,
    ) -> Self {
        let default_eth_send_raw_transaction =
            MockJsonRpcProviders::when(JsonRpcMethod::EthSendRawTransaction)
                .respond_for_all_with(send_raw_transaction_response());
        (override_mock)(default_eth_send_raw_transaction)
            .build()
            .expect_rpc_calls(&self.setup);
        self
    }

    pub fn send_raw_transaction_expecting(self, expected_sent_tx: &str) -> Self {
        let signed = decode_transaction(expected_sent_tx);
        let signer = recover_signer(&signed)
            .expect("BUG: cannot recover the signer of minter's ETH transaction");
        assert_eq!(
            signer,
            minter_address(),
            "BUG: minter's ETH transaction was not signed by the minter"
        );

        let tx_hash = *signed.hash();
        self.send_raw_transaction(|mock| {
            mock.with_request_params(json!([expected_sent_tx]))
                .respond_with(JsonRpcProvider::Provider1, tx_hash)
        })
    }

    pub fn expect_status_sent(self) -> FinalizedTransactionCountProcessWithdrawal<T, Req> {
        let tx_hash = match self
            .setup
            .as_ref()
            .retrieve_eth_status(self.withdrawal_request.withdrawal_id())
        {
            RetrieveEthStatus::TxSent(tx) => tx.transaction_hash,
            other => panic!("BUG: unexpected transactions status {other:?}"),
        };
        FinalizedTransactionCountProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: self.withdrawal_request,
            sent_transaction_hash: tx_hash,
        }
    }

    pub fn expect_transaction_not_created(self) -> T {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_request.withdrawal_id()),
            RetrieveEthStatus::Pending,
            "BUG: unexpected status while processing withdrawal"
        );
        MinterEventAssert::from_fetching_all_events(self.setup).assert_has_no_event_satisfying(
            |event| {
                matches!(event, EventPayload::CreatedTransaction { withdrawal_id, .. }
                    if withdrawal_id == self.withdrawal_request.withdrawal_id())
            },
        )
    }
}

pub struct FinalizedTransactionCountProcessWithdrawal<T, Req> {
    setup: T,
    withdrawal_request: Req,
    sent_transaction_hash: String,
}

impl<T: AsRef<CkEthSetup>, Req: HasWithdrawalId>
    FinalizedTransactionCountProcessWithdrawal<T, Req>
{
    pub fn retrieve_finalized_transaction_count<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder,
    >(
        self,
        mut override_mock: F,
    ) -> Self {
        let default_eth_get_latest_transaction_count =
            MockJsonRpcProviders::when(JsonRpcMethod::EthGetTransactionCount)
                .respond_for_all_with(transaction_count_response(1))
                .with_request_params(json!([MINTER_ADDRESS, "finalized"]));
        (override_mock)(default_eth_get_latest_transaction_count)
            .build()
            .expect_rpc_calls(&self.setup);
        self
    }

    pub fn expect_finalized_transaction(self) -> TransactionReceiptProcessWithdrawal<T, Req> {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_request.withdrawal_id()),
            RetrieveEthStatus::TxSent(EthTransaction {
                transaction_hash: self.sent_transaction_hash.clone()
            }),
            "BUG: unexpected status while processing withdrawal"
        );
        TransactionReceiptProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: self.withdrawal_request,
            sent_transaction_hash: self.sent_transaction_hash,
        }
    }

    pub fn expect_pending_transaction(self) -> ProcessWithdrawal<T, Req> {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_request.withdrawal_id()),
            RetrieveEthStatus::TxSent(EthTransaction {
                transaction_hash: self.sent_transaction_hash.clone()
            }),
            "BUG: unexpected status while processing withdrawal"
        );
        ProcessWithdrawal {
            setup: self.setup,
            withdrawal_request: self.withdrawal_request,
        }
    }
}

pub struct TransactionReceiptProcessWithdrawal<T, Req> {
    pub setup: T,
    pub withdrawal_request: Req,
    pub sent_transaction_hash: String,
}

impl<T: AsRef<CkEthSetup>, Req: HasWithdrawalId> TransactionReceiptProcessWithdrawal<T, Req> {
    pub fn retrieve_transaction_receipt<
        F: FnMut(MockJsonRpcProvidersBuilder) -> MockJsonRpcProvidersBuilder,
    >(
        self,
        mut override_mock: F,
    ) -> Self {
        let default_eth_get_transaction_receipt =
            MockJsonRpcProviders::when(JsonRpcMethod::EthGetTransactionReceipt)
                .respond_for_all_with(transaction_receipt(self.sent_transaction_hash.clone()));
        (override_mock)(default_eth_get_transaction_receipt)
            .build()
            .expect_rpc_calls(&self.setup);
        self.setup.as_ref().env.tick();
        self
    }

    pub fn expect_status(self, status: RetrieveEthStatus) -> Self {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_request.withdrawal_id()),
            status,
            "BUG: unexpected status while processing withdrawal"
        );
        self
    }

    pub fn expect_finalized_status(self, status: TxFinalizedStatus) -> T {
        assert_eq!(
            self.setup
                .as_ref()
                .retrieve_eth_status(self.withdrawal_request.withdrawal_id()),
            RetrieveEthStatus::TxFinalized(status),
            "BUG: unexpected finalized status while processing withdrawal"
        );
        self.setup
            .as_ref()
            .check_audit_logs_and_upgrade_as_ref(Default::default());
        self.setup
    }
}

fn assert_contains_unique_event(events: &[Event], payload: EventPayload) {
    match events.iter().filter(|e| e.payload == payload).count() {
        0 => panic!("missing the event payload {payload:#?} in audit log {events:#?}"),
        1 => (),
        n => panic!("event payload {payload:#?} appears {n} times in audit log {events:#?}"),
    }
}

pub fn encode_principal(principal: Principal) -> String {
    let n = principal.as_slice().len();
    assert!(n <= 29);
    let mut fixed_bytes = [0_u8; 32];
    fixed_bytes[0] = n as u8;
    fixed_bytes[1..=n].copy_from_slice(principal.as_slice());
    format!("0x{}", hex::encode(fixed_bytes))
}

fn set_transaction_failed(receipt: &mut alloy_rpc_types_eth::TransactionReceipt) {
    set_transaction_status(receipt, false)
}

fn set_transaction_succeeded(receipt: &mut alloy_rpc_types_eth::TransactionReceipt) {
    set_transaction_status(receipt, true)
}

fn set_transaction_status(receipt: &mut alloy_rpc_types_eth::TransactionReceipt, succeeded: bool) {
    receipt
        .inner
        .as_receipt_with_bloom_mut()
        .expect("BUG: transaction receipt without an EIP-658 status")
        .receipt
        .status = succeeded.into();
}

pub fn increment_max_priority_fee_per_gas(fee_history: &mut alloy_rpc_types_eth::FeeHistory) {
    let rewards_per_block = fee_history
        .reward
        .as_mut()
        .expect("BUG: fee history without rewards");
    for rewards in rewards_per_block.iter_mut() {
        for reward in rewards.iter_mut() {
            *reward = reward
                .checked_add(1)
                .unwrap()
                .max(1_500_000_000_u128 + 1_u128);
        }
    }
}

pub fn increment_base_fee_per_gas(fee_history: &mut alloy_rpc_types_eth::FeeHistory) {
    for base_fee_per_gas in fee_history.base_fee_per_gas.iter_mut() {
        *base_fee_per_gas = base_fee_per_gas.checked_add(1).unwrap();
    }
}

pub fn double_and_increment_base_fee_per_gas(fee_history: &mut alloy_rpc_types_eth::FeeHistory) {
    for base_fee_per_gas in fee_history.base_fee_per_gas.iter_mut() {
        *base_fee_per_gas = base_fee_per_gas
            .checked_mul(2)
            .and_then(|f| f.checked_add(1))
            .unwrap();
    }
}
