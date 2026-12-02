use crate::common::local_replica;
use crate::common::local_replica::{create_and_install_icrc_ledger, test_identity};
use crate::common::utils::{
    get_rosetta_blocks_from_icrc1_ledger, metrics_gauge_value, wait_for_rosetta_block,
};
use crate::local_replica::create_and_install_custom_icrc_ledger;
use candid::{Decode, Encode, Nat, Principal};
use common::local_replica::get_custom_agent;
use ic_agent::identity::BasicIdentity;
use ic_agent::{Agent, Identity};
use ic_base_types::{CanisterId, PrincipalId};
use ic_icrc_rosetta::common::constants::STATUS_COMPLETED;
use ic_icrc_rosetta::common::types::{BlockMetadata, Error, FeeCollectorMetadata, OperationType};
use ic_icrc_rosetta::common::utils::utils::icrc1_rosetta_block_to_rosetta_core_transaction;
use ic_icrc_rosetta::common::utils::utils::{
    icrc1_operation_to_rosetta_core_operations, icrc1_rosetta_block_to_rosetta_core_block,
};
use ic_icrc_rosetta::construction_api::types::ConstructionMetadataRequestOptions;
use ic_icrc_rosetta::data_api::types::{QueryBlockRangeRequest, QueryBlockRangeResponse};
use ic_icrc_rosetta_client::RosettaClient;
use ic_icrc_rosetta_runner::RosettaClientArgsBuilder;
use ic_icrc_rosetta_runner::{
    DEFAULT_DECIMAL_PLACES, RosettaContext, RosettaOptions, start_rosetta,
};
use ic_icrc_rosetta_runner::{DEFAULT_TOKEN_SYMBOL, make_transaction_with_rosetta_client_binary};
use ic_icrc1_ledger::{InitArgs, InitArgsBuilder, Tokens};
use ic_icrc1_test_utils::KeyPairGenerator;
use ic_icrc1_test_utils::icrc3::BlockBuilder;
use ic_icrc1_test_utils::{
    ArgWithCaller, DEFAULT_TRANSFER_FEE, LedgerEndpointArg, minter_identity,
    valid_transactions_strategy,
};
use ic_icrc1_tokens_u256::U256;
use ic_rosetta_api::DEFAULT_BLOCKCHAIN;
use icrc_ledger_agent::CallMode;
use icrc_ledger_agent::Icrc1Agent;
use icrc_ledger_types::icrc::generic_value::ICRC3Value;
use icrc_ledger_types::icrc1::account::Account;
use icrc_ledger_types::icrc1::transfer::TransferArg;
use icrc_ledger_types::icrc2::approve::ApproveArgs;
use icrc_ledger_types::icrc2::transfer_from::TransferFromArgs;
use icrc_ledger_types::icrc107::schema::BTYPE_107;
use lazy_static::lazy_static;
use num_traits::cast::ToPrimitive;
use pocket_ic::{PocketIc, PocketIcBuilder};
use proptest::prelude::ProptestConfig;
use proptest::proptest;
use proptest::strategy::Strategy;
use proptest::test_runner::Config as TestRunnerConfig;
use proptest::test_runner::TestRunner;
use rosetta_core::identifiers::*;
use rosetta_core::miscellaneous::OperationStatus;
pub use rosetta_core::models::Ed25519KeyPair as EdKeypair;
use rosetta_core::models::RosettaSupportedKeyPair;
pub use rosetta_core::models::Secp256k1KeyPair;
use rosetta_core::objects::*;
use rosetta_core::request_types::*;
use rosetta_core::response_types::BlockResponse;
use rosetta_core::response_types::ConstructionPreprocessResponse;
use std::collections::HashMap;
use std::collections::HashSet;
use std::io::Read;
use std::time::Instant;
use std::{
    path::PathBuf,
    process::Command,
    sync::Arc,
    time::{Duration, SystemTime},
};
use strum::IntoEnumIterator;
use tempfile::NamedTempFile;
use tokio::runtime::Runtime;

pub mod common;

lazy_static! {
    pub static ref TEST_ACCOUNT: Account = test_identity().sender().unwrap().into();
    pub static ref MAX_NUM_GENERATED_BLOCKS: usize = 20;
    pub static ref MAX_BLOCKS_PER_REQUEST: usize = 2000;
    pub static ref NUM_TEST_CASES: u32 = 1;
    pub static ref MINTING_IDENTITY: Arc<BasicIdentity> = Arc::new(minter_identity());
}

fn path_from_env(var: &str) -> PathBuf {
    std::fs::canonicalize(
        std::env::var(var).unwrap_or_else(|_| panic!("Environment variable {var} is not set")),
    )
    .unwrap()
}

fn rosetta_bin() -> PathBuf {
    path_from_env("ROSETTA_BIN_PATH")
}

fn rosetta_client_bin() -> PathBuf {
    path_from_env("ROSETTA_CLIENT_BIN_PATH")
}

fn rosetta_cli() -> String {
    match std::env::var("ROSETTA_CLI").ok() {
        Some(binary) => binary,
        None => String::from("rosetta-cli"),
    }
}

fn local(file: &str) -> String {
    match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(path) => std::path::PathBuf::from(path)
            .join(file)
            .into_os_string()
            .into_string()
            .unwrap(),
        Err(_) => String::from(file),
    }
}

struct Setup {
    minting_account: Account,
    pocket_ic: PocketIc,
    port: u16,
    icrc1_ledger_canister_id: Principal,
    icrc1_ledger_canister_init_args: InitArgs,
}

impl Setup {
    fn builder() -> SetupBuilder {
        SetupBuilder {
            icrc1_ledger_init_args_builder: None,
            custom_ledger_wasm: None,
        }
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        self.pocket_ic.stop_live();
    }
}

fn icrc3_test_ledger() -> Vec<u8> {
    std::fs::read(std::env::var("ICRC3_TEST_LEDGER_CANISTER_WASM_PATH").unwrap()).unwrap()
}

struct SetupBuilder {
    icrc1_ledger_init_args_builder: Option<InitArgsBuilder>,
    custom_ledger_wasm: Option<Vec<u8>>,
}

impl SetupBuilder {
    fn with_initial_balance(mut self, account: impl Into<Account>, amount: impl Into<Nat>) -> Self {
        self.icrc1_ledger_init_args_builder = Some(
            self.icrc1_ledger_init_args_builder
                .unwrap_or_else(local_replica::icrc_ledger_default_args_builder)
                .with_initial_balance(account, amount),
        );
        self
    }

    fn with_custom_ledger_wasm(mut self, ledger_wasm: Vec<u8>) -> Self {
        self.custom_ledger_wasm = Some(ledger_wasm);
        self
    }

    fn build(self) -> Setup {
        let minting_account = Account::from(MINTING_IDENTITY.sender().unwrap());
        let mut pocket_ic = PocketIcBuilder::new()
            .with_nns_subnet()
            .with_sns_subnet()
            .build();

        let init_args = self
            .icrc1_ledger_init_args_builder
            .unwrap_or(local_replica::icrc_ledger_default_args_builder())
            .with_minting_account(minting_account)
            .build();
        let canister_id = match self.custom_ledger_wasm {
            None => create_and_install_icrc_ledger(&pocket_ic, init_args.clone(), None),
            Some(ledger_wasm) => create_and_install_custom_icrc_ledger(
                &pocket_ic,
                init_args.clone(),
                ledger_wasm,
                None,
            ),
        };

        let subnet_id = pocket_ic.get_subnet(canister_id).unwrap();
        println!("Installed the ICRC1 ledger canister ({canister_id}) onto {subnet_id:?}");
        let sns_subnet_id = pocket_ic.topology().get_sns().unwrap();
        assert_eq!(
            subnet_id, sns_subnet_id,
            "The canister subnet {subnet_id} does not match the SNS subnet {sns_subnet_id}"
        );

        let endpoint = pocket_ic.make_live(None);
        let port = endpoint.port().unwrap();
        Setup {
            minting_account,
            pocket_ic,
            port,
            icrc1_ledger_canister_id: canister_id,
            icrc1_ledger_canister_init_args: init_args,
        }
    }
}

pub struct RosettaTestingEnvironment {
    // The '_' character is needed for the rosetta context to be allowed to never be used as it must not go out of scope and be killed.
    _rosetta_context: RosettaContext,
    rosetta_client: RosettaClient,
    icrc1_agent: Arc<Icrc1Agent>,
    icrc1_ledger_id: Principal,
    icrc1_ledger_init_args: InitArgs,
    network_identifier: NetworkIdentifier,
}

struct RosettaTestingEnvironmentBuilder {
    icrc1_ledger_canister_id: Principal,
    icrc1_ledger_init_args: InitArgs,
    transfer_args_for_block_generating: Option<Vec<ArgWithCaller>>,
    offline: bool,
    port: u16,
    icrc1_symbol: Option<String>,
    log_file_path: Option<String>,
    store_dir: Option<String>,
}

/// Timeout for the Rosetta client to wait for transactions to be added to the blockchain.
const ROSETTA_CLIENT_TIMEOUT: Duration = Duration::from_secs(120);

impl RosettaTestingEnvironmentBuilder {
    pub fn new(setup: &Setup) -> Self {
        Self {
            icrc1_ledger_canister_id: setup.icrc1_ledger_canister_id,
            icrc1_ledger_init_args: setup.icrc1_ledger_canister_init_args.clone(),
            transfer_args_for_block_generating: None,
            offline: false,
            port: setup.port,
            icrc1_symbol: None,
            log_file_path: None,
            store_dir: None,
        }
    }

    pub fn with_args_with_caller(mut self, transfer_args: Vec<ArgWithCaller>) -> Self {
        self.transfer_args_for_block_generating = Some(transfer_args);
        self
    }

    pub fn with_offline_rosetta(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    pub fn with_icrc1_symbol(mut self, symbol: String) -> Self {
        self.icrc1_symbol = Some(symbol);
        self
    }

    pub fn with_log_file_path(mut self, log_file_path: String) -> Self {
        self.log_file_path = Some(log_file_path);
        self
    }

    /// Makes Rosetta use a file-backed store in the given directory instead of an in-memory one.
    pub fn with_store_dir(mut self, store_dir: String) -> Self {
        self.store_dir = Some(store_dir);
        self
    }

    pub async fn build(&self) -> RosettaTestingEnvironment {
        let mut block_idxes = vec![];

        if let Some(args) = &self.transfer_args_for_block_generating {
            for ArgWithCaller {
                caller,
                arg,
                principal_to_basic_identity: _,
            } in args.clone().into_iter()
            {
                let caller_agent = Icrc1Agent {
                    agent: get_custom_agent(caller.clone(), self.port).await,
                    ledger_canister_id: self.icrc1_ledger_canister_id,
                };
                block_idxes.push(match arg {
                    LedgerEndpointArg::ApproveArg(approve_arg) => caller_agent
                        .approve(approve_arg.clone())
                        .await
                        .unwrap()
                        .unwrap()
                        .0
                        .to_u64()
                        .unwrap(),
                    LedgerEndpointArg::TransferArg(transfer_arg) => caller_agent
                        .transfer(transfer_arg.clone())
                        .await
                        .unwrap()
                        .unwrap()
                        .0
                        .to_u64()
                        .unwrap(),
                    LedgerEndpointArg::TransferFromArg(transfer_from_arg) => caller_agent
                        .transfer_from(transfer_from_arg.clone())
                        .await
                        .unwrap()
                        .unwrap()
                        .0
                        .to_u64()
                        .unwrap(),
                });
            }
        }

        // Create a testing agent
        let icrc1_agent = Arc::new(Icrc1Agent {
            agent: local_replica::get_testing_agent(self.port).await,
            ledger_canister_id: self.icrc1_ledger_canister_id,
        });
        let replica_url = format!("http://localhost:{}", self.port);
        let rosetta_context = start_rosetta(
            &rosetta_bin(),
            RosettaOptions {
                ledger_id: self.icrc1_ledger_canister_id,
                network_url: Some(replica_url),
                offline: self.offline,
                symbol: Some(
                    self.icrc1_symbol
                        .clone()
                        .unwrap_or(DEFAULT_TOKEN_SYMBOL.to_string()),
                ),
                log_file: self.log_file_path.clone(),
                store_type: if self.store_dir.is_some() {
                    "file".to_owned()
                } else {
                    RosettaOptions::default().store_type
                },
                multi_tokens_store_dir: self.store_dir.clone(),
                ..RosettaOptions::default()
            },
        )
        .await;
        let rosetta_client = RosettaClient::from_str_url_and_timeout(
            &format!("http://0.0.0.0:{}", rosetta_context.port),
            ROSETTA_CLIENT_TIMEOUT,
        )
        .expect("Unable to parse url");

        let network_identifier = NetworkIdentifier::new(
            DEFAULT_BLOCKCHAIN.to_owned(),
            CanisterId::try_from(PrincipalId(self.icrc1_ledger_canister_id))
                .unwrap()
                .to_string(),
        );

        // Wait for rosetta to catch up with the ledger
        if let Some(last_block_idx) = block_idxes.last() {
            let rosetta_last_block_idx = wait_for_rosetta_block(
                &rosetta_client,
                network_identifier.clone(),
                *last_block_idx,
            )
            .await;
            assert_eq!(
                Some(*last_block_idx),
                rosetta_last_block_idx,
                "Wait for rosetta sync failed."
            );
        }

        RosettaTestingEnvironment {
            _rosetta_context: rosetta_context,
            rosetta_client,
            icrc1_agent,
            icrc1_ledger_id: self.icrc1_ledger_canister_id,
            icrc1_ledger_init_args: self.icrc1_ledger_init_args.clone(),
            network_identifier,
        }
    }
}

async fn assert_rosetta_balance(
    account: Account,
    block_index: u64,
    balance: u64,
    rosetta_client: &RosettaClient,
    network_identifier: NetworkIdentifier,
) {
    println!("Checking balance for account: {account:?} at block index {block_index}");
    let start = Instant::now();
    let timeout = Duration::from_secs(30);
    loop {
        let latest_rosetta_block =
            wait_for_rosetta_block(rosetta_client, network_identifier.clone(), block_index)
                .await
                .expect("Unable to call wait_for_rosetta_block");
        if latest_rosetta_block >= block_index {
            break;
        } else {
            println!(
                "Waited for rosetta, received block index {latest_rosetta_block} but expected {block_index}, waiting some more..."
            );
        }
        if start.elapsed() > timeout {
            panic!("Failed to get block index {block_index} within {timeout:?}");
        }
    }
    let rosetta_balance = rosetta_client
        .account_balance(block_index, account.into(), network_identifier.clone())
        .await
        .expect("Unable to call account_balance")
        .balances
        .first()
        .unwrap()
        .clone()
        .value;
    assert_eq!(rosetta_balance, balance.to_string());
}

#[test]
fn test_ledger_symbol_check() {
    let result = std::panic::catch_unwind(|| {
        let rt = Runtime::new().unwrap();
        let setup = Setup::builder().build();
        rt.block_on(async {
            RosettaTestingEnvironmentBuilder::new(&setup)
                .with_icrc1_symbol("WRONG_SYMBOL".to_string())
                .build()
                .await;
        });
    });
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .downcast_ref::<String>()
            .unwrap()
            .contains("Provided symbol does not match symbol retrieved in online mode.")
    );
}

#[test]
fn test_network_list() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup)
            .with_offline_rosetta(true)
            .build()
            .await;
        let network_list = env
            .rosetta_client
            .network_list()
            .await
            .expect("Unable to call network_list")
            .network_identifiers;
        let expected = NetworkIdentifier::new(
            DEFAULT_BLOCKCHAIN.to_owned(),
            env.icrc1_ledger_id.to_string(),
        );
        assert_eq!(network_list, vec![expected]);
    });
}

#[test]
fn test_network_options() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup)
            .with_offline_rosetta(true)
            .build()
            .await;
        let network_options = env
            .rosetta_client
            .network_options(env.network_identifier.clone())
            .await
            .expect("Unable to call network_options");

        assert_eq!(
            network_options.allow.operation_statuses,
            vec![OperationStatus::new("COMPLETED".to_string(), true)]
        );
        assert_eq!(
            network_options.allow.operation_types,
            OperationType::iter()
                .map(|op| op.to_string())
                .collect::<Vec<String>>()
        );
        assert_eq!(network_options.allow.errors.len(), 14);
        assert!(network_options.allow.historical_balance_lookup);
    });
}

/// Rosetta must not answer `/account/balance` above the highest block for which account balances
/// have been computed, even though `/block` already serves the higher blocks. The database is
/// prepared with a block that has been stored but not processed, and Rosetta is started offline so
/// that its synchronization does not process it before the queries are made.
#[test]
fn test_account_balance_is_not_served_above_the_highest_processed_block() {
    use ic_icrc_rosetta::common::storage::storage_client::StorageClient;
    use ic_icrc_rosetta::common::storage::types::{
        IcrcBlock, IcrcOperation, IcrcTransaction, RosettaBlock,
    };

    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();
    let store_dir = tempfile::TempDir::new().unwrap();

    let a = Account {
        owner: Principal::anonymous(),
        subaccount: None,
    };
    let b = Account {
        owner: Principal::management_canister(),
        subaccount: None,
    };
    let block = |operation, timestamp, index| {
        RosettaBlock::from_icrc_ledger_block(
            IcrcBlock {
                parent_hash: None,
                transaction: IcrcTransaction {
                    operation,
                    created_at_time: Some(timestamp),
                    memo: None,
                },
                effective_fee: None,
                timestamp,
                fee_collector: None,
                fee_collector_block_index: None,
                btype: None,
            },
            index,
        )
    };
    // The balance of `b` is 100_000 at block 1 and 40_000 at block 2.
    let blocks = [
        block(
            IcrcOperation::Mint {
                to: a,
                amount: Nat::from(1_000_000_u64),
                fee: None,
            },
            1000,
            0,
        ),
        block(
            IcrcOperation::Transfer {
                from: a,
                to: b,
                spender: None,
                amount: Nat::from(100_000_u64),
                fee: Some(Nat::from(10_000_u64)),
            },
            2000,
            1,
        ),
        block(
            IcrcOperation::Transfer {
                from: b,
                to: a,
                spender: None,
                amount: Nat::from(50_000_u64),
                fee: Some(Nat::from(10_000_u64)),
            },
            3000,
            2,
        ),
    ];

    rt.block_on(async {
        // Rosetta stores the database of a token in `<ledger id>.db` in the store directory.
        {
            let storage_client = StorageClient::new_persistent(
                &store_dir
                    .path()
                    .join(format!("{}.db", setup.icrc1_ledger_canister_id)),
            )
            .await
            .unwrap();
            storage_client
                .store_blocks(blocks[..2].to_vec())
                .await
                .unwrap();
            storage_client.update_account_balances().await.unwrap();
            storage_client
                .store_blocks(blocks[2..].to_vec())
                .await
                .unwrap();
        }

        let env = RosettaTestingEnvironmentBuilder::new(&setup)
            .with_offline_rosetta(true)
            .with_store_dir(store_dir.path().to_str().unwrap().to_owned())
            .build()
            .await;

        // `/block` serves the stored but unprocessed block, while `/network/status` reports the
        // highest processed block.
        let block_2 = env
            .rosetta_client
            .block(
                env.network_identifier.clone(),
                PartialBlockIdentifier {
                    index: Some(2),
                    hash: None,
                },
            )
            .await
            .expect("Unable to call block")
            .block
            .expect("Block 2 should be served");
        assert_eq!(block_2.block_identifier.index, 2);
        let network_status = env
            .rosetta_client
            .network_status(env.network_identifier.clone())
            .await
            .expect("Unable to call network_status");
        assert_eq!(network_status.current_block_identifier.index, 1);

        // A balance at the processed block is served.
        let response = env
            .rosetta_client
            .account_balance(1, b.into(), env.network_identifier.clone())
            .await
            .expect("Unable to call account_balance");
        assert_eq!(response.block_identifier.index, 1);
        assert_eq!(response.balances[0].value, "100000");

        // A balance at the unprocessed block is rejected with a retriable error rather than being
        // answered with the balance at block 1 labelled as block 2.
        let error = env
            .rosetta_client
            .account_balance(2, b.into(), env.network_identifier.clone())
            .await
            .expect_err("The balance at an unprocessed block should not be served");
        assert_eq!(error.0.code, 14, "{error:?}");
        assert!(error.0.retriable, "{error:?}");
    });
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(*NUM_TEST_CASES))]
    #[test]
fn test_network_status(args_with_caller in valid_transactions_strategy(
        (*MINTING_IDENTITY).clone(),
        DEFAULT_TRANSFER_FEE,
        *MAX_NUM_GENERATED_BLOCKS,
        SystemTime::now(),
    )) {
    // Create a tokio environment to conduct async calls
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    // Wrap async calls in a blocking Block
    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup)
            .with_args_with_caller(args_with_caller.clone())
            .build()
            .await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        // Get the blocks from the ledger to compare against rosetta
        let rosetta_blocks = get_rosetta_blocks_from_icrc1_ledger(env.icrc1_agent,0,*MAX_BLOCKS_PER_REQUEST).await;

        if !args_with_caller.is_empty(){
        assert!(
            !rosetta_blocks.is_empty(),
            "there should be blocks in the ledger"
        );

        let rosetta_response = env.rosetta_client
            .network_status(env.network_identifier.clone())
            .await
            .expect("Unable to call network_status");

        assert_eq!(
            rosetta_blocks.last().unwrap().index,
            rosetta_response.current_block_identifier.index,
            "Chain length does not match"
        );
        assert_eq!(
            rosetta_response.current_block_identifier.index, args_with_caller.len() as u64,
            "current_block_identifier index should be args_with_caller.len()"
        );

        assert_eq!(
            hex::encode(rosetta_blocks.first().unwrap().clone().get_block_hash()),
            rosetta_response.genesis_block_identifier.hash,
            "Genesis block hashes do not match"
        );
        assert_eq!(
            hex::encode(rosetta_blocks.last().unwrap().clone().get_block_hash()),
            rosetta_response.current_block_identifier.hash,
            "Current block hashes do not match"
        );
        assert_eq!(
            hex::encode(rosetta_blocks.first().unwrap().clone().get_block_hash()),
            rosetta_response.oldest_block_identifier.unwrap().hash,
            "Genesis block hashes do not match"
        );
        assert_eq!(
            Duration::from_nanos(rosetta_blocks.last().unwrap().get_timestamp()).as_millis() as u64,
            rosetta_response.current_block_timestamp
        );
    }
    });

}

}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(*NUM_TEST_CASES))]
    #[test]
    fn test_blocks(args_with_caller in valid_transactions_strategy(
        (*MINTING_IDENTITY).clone(),
        DEFAULT_TRANSFER_FEE,
        *MAX_NUM_GENERATED_BLOCKS,
        SystemTime::now(),
    )) {
    // Create a tokio environment to conduct async calls
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    // Wrap async calls in a blocking Block
     rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup)
            .with_args_with_caller(args_with_caller.clone())
            .build()
            .await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        if !args_with_caller.is_empty(){

    for block in get_rosetta_blocks_from_icrc1_ledger(env.icrc1_agent,0,*MAX_BLOCKS_PER_REQUEST).await.into_iter(){
        let mut expected_block_response = BlockResponse::new(
            Some(
                icrc1_rosetta_block_to_rosetta_core_block(block.clone(), Currency {
                    symbol: env.icrc1_ledger_init_args.token_symbol.clone(),
                    decimals: env.icrc1_ledger_init_args
                    .decimals
                    .unwrap_or(DEFAULT_DECIMAL_PLACES) as u32,
                    ..Default::default()
                }).unwrap(),
            ));
            expected_block_response.block.iter_mut().for_each(|block| block.transactions.iter_mut().for_each(|tx| {
                tx.operations.iter_mut().for_each(|op| {
                    op.status = Some(STATUS_COMPLETED.to_string());
                })
            }));

        assert_eq!(hex::encode(block.clone().get_block_hash()),expected_block_response.clone().block.unwrap().block_identifier.hash);
                // Rosetta should be able to handle blockidentifieres with both the hash and the block index set
        let actual_block_response = env.rosetta_client.block(env.network_identifier.clone(), PartialBlockIdentifier{
            hash:Some(hex::encode(block.clone().get_block_hash())),
            index:Some(block.index)
        })
        .await
        .expect("Failed to find block in Rosetta");
        assert_eq!(expected_block_response,actual_block_response);

        // Rosetta should be able to handle blockidentifieres with only the hash set
        let actual_block_response = env.rosetta_client.block(env.network_identifier.clone(), PartialBlockIdentifier{
            hash:Some(hex::encode(block.clone().get_block_hash())),
            index:None
        })
        .await
        .expect("Failed to find block in Rosetta");
        assert_eq!(expected_block_response,actual_block_response);

        // Rosetta should be able to handle blockidentifieres with only the index set
        let actual_block_response = env.rosetta_client.block(env.network_identifier.clone(), PartialBlockIdentifier{
            hash:None,
            index:Some(block.index)
        })
        .await
        .expect("Failed to find block in Rosetta");
        assert_eq!(expected_block_response,actual_block_response);
    }}

    // If no hash or index was provided rosetta should return the last block
    let last_block = env.rosetta_client.block(env.network_identifier.clone(), PartialBlockIdentifier{
        hash:None,
        index:None
    }).await.expect("failed to get last block");
    assert_eq!(last_block.block.unwrap().block_identifier.index as usize, args_with_caller.len());
  });
 }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(*NUM_TEST_CASES))]
    #[test]
    fn test_block_transaction(args_with_caller in valid_transactions_strategy(
        (*MINTING_IDENTITY).clone(),
        DEFAULT_TRANSFER_FEE,
        *MAX_NUM_GENERATED_BLOCKS,
        SystemTime::now(),
    )) {
    // Create a tokio environment to conduct async calls
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    // Wrap async calls in a blocking Block
     rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup)
            .with_args_with_caller(args_with_caller.clone())
            .build()
            .await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        if !args_with_caller.is_empty(){

    for block in get_rosetta_blocks_from_icrc1_ledger(env.icrc1_agent,0,*MAX_BLOCKS_PER_REQUEST).await.into_iter() {
        let mut expected_block_transaction_response =   rosetta_core::response_types::BlockTransactionResponse {
            transaction: icrc1_rosetta_block_to_rosetta_core_transaction(block.clone(), Currency {
                symbol: env.icrc1_ledger_init_args.token_symbol.clone(),
                decimals: env.icrc1_ledger_init_args
                .decimals
                .unwrap_or(DEFAULT_DECIMAL_PLACES) as u32,
                ..Default::default()
            }).unwrap()};

            expected_block_transaction_response.transaction.operations.iter_mut().for_each(|op| {
                    op.status = Some(STATUS_COMPLETED.to_string());
                });

        assert_eq!(hex::encode(block.clone().get_transaction_hash()),expected_block_transaction_response.clone().transaction.transaction_identifier.hash);

                // Rosetta should be able to handle blockidentifieres with both the hash and the block index set
        let actual_block_transaction_response = env.rosetta_client.block_transaction(env.network_identifier.clone(),
            BlockIdentifier {
                            index: block.index,
                            hash: hex::encode(block.clone().get_block_hash()),

        }, TransactionIdentifier{ hash: hex::encode(block.clone().get_transaction_hash()) })
        .await
        .expect("Failed to find block in Rosetta");
        assert_eq!(expected_block_transaction_response,actual_block_transaction_response);

        assert!(env.rosetta_client.block_transaction(env.network_identifier.clone(),
        BlockIdentifier {
                        index: u64::MAX,
                        hash: hex::encode(block.clone().get_block_hash()),

    }, TransactionIdentifier{ hash: hex::encode(block.clone().get_transaction_hash()) })
    .await.is_err());

    assert!(env.rosetta_client.block_transaction(env.network_identifier.clone(),
    BlockIdentifier {
                    index: block.index,
                    hash: hex::encode("wrong hash"),

    }, TransactionIdentifier{ hash: hex::encode(block.clone().get_transaction_hash()) })
    .await.is_err());

    assert!(env.rosetta_client.block_transaction(env.network_identifier.clone(),
        BlockIdentifier {
                        index: block.index,
                        hash: hex::encode(block.clone().get_block_hash()),

}, TransactionIdentifier{ hash: hex::encode("wrong tx hash") })
.await.is_err());
    }
}
 });
 }
}

#[test]
fn test_mempool() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        let transaction_identifiers = env
            .rosetta_client
            .mempool(env.network_identifier.clone())
            .await
            .expect("Unable to call mempool")
            .transaction_identifiers;
        assert_eq!(transaction_identifiers, vec![]);

        let transaction_id = TransactionIdentifier {
            hash: "1234".to_string(),
        };
        let mempool_transaction_request =
            MempoolTransactionRequest::new(env.network_identifier, transaction_id);
        let response = env
            .rosetta_client
            .mempool_transaction(mempool_transaction_request)
            .await;
        let err = response.expect_err("expected an error");
        assert_eq!(err, Error::mempool_transaction_missing());
    });
}

#[test]
fn test_construction_preprocess() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        let construction_preprocess_response = env
            .rosetta_client
            .construction_preprocess(vec![], env.network_identifier)
            .await
            .expect("Unable to call Construction Preprocess");
        let expected = ConstructionPreprocessResponse {
            options: Some(
                ConstructionMetadataRequestOptions {
                    suggested_fee: true,
                }
                .try_into()
                .unwrap(),
            ),
            required_public_keys: None,
        };
        assert_eq!(construction_preprocess_response, expected);
    });
}

#[test]
fn test_construction_derive() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        let key_pair = EdKeypair::generate(10);
        let principal_id = key_pair.generate_principal_id().unwrap();
        let public_key = ic_rosetta_test_utils::to_public_key(&key_pair);
        let account = Account {
            owner: principal_id.into(),
            subaccount: None,
        };

        let request = ConstructionDeriveRequest {
            network_identifier: env.network_identifier.clone(),
            public_key: public_key.clone(),
            metadata: None,
        };
        let account_identifier = env
            .rosetta_client
            .construction_derive(request.clone())
            .await
            .expect("Unable to call /construction/derive")
            .account_identifier
            .expect("/construction/derive did not return an account identifier");
        assert_eq!(account_identifier, account.into());
    });
}

/// Adds the block to the ledger
pub async fn add_block(
    agent: &Agent,
    ledger_canister_id: &Principal,
    block: &ICRC3Value,
) -> Result<Nat, String> {
    let result = agent
        .update(ledger_canister_id, "add_block")
        .with_arg(Encode!(block).expect("failed to encode arg"))
        .call_and_wait()
        .await
        .expect("failed to add block");
    Decode!(&result, Result<Nat, String>).unwrap()
}

#[test]
fn test_error_backoff() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_custom_ledger_wasm(icrc3_test_ledger())
        .build();

    rt.block_on(async {
        let mut log_file = NamedTempFile::new().expect("failed to create a temp file");

        let env = RosettaTestingEnvironmentBuilder::new(&setup)
            .with_log_file_path(log_file.path().to_str().unwrap().to_string())
            .build()
            .await;

        let agent = get_custom_agent(Arc::new(test_identity()), setup.port).await;

        let block0 = BlockBuilder::new(0, 1000)
            .mint(*TEST_ACCOUNT, Tokens::from(1_000_u64))
            .build();
        let block_index = add_block(&agent, &env.icrc1_ledger_id, &block0)
            .await
            .expect("failed to add block");
        assert_eq!(block_index, Nat::from(0_u64));

        let block_index =
            wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;
        assert_eq!(block_index.unwrap(), 0);

        assert_rosetta_balance(
            *TEST_ACCOUNT,
            0,
            1000_u64,
            &env.rosetta_client,
            env.network_identifier.clone(),
        )
        .await;

        let mut log_contents = String::new();
        log_file
            .read_to_string(&mut log_contents)
            .expect("failed to read log file");
        assert!(log_contents.contains("Fully synched to block height: 0"));
        assert!(!log_contents.contains("Error encountered, waiting"));

        let block1 = ICRC3Value::Text("invalid block".to_string());
        let block_index = add_block(&agent, &env.icrc1_ledger_id, &block1)
            .await
            .expect("failed to add block");
        assert_eq!(block_index, Nat::from(1_u64));

        let mut found_backoff_message = false;
        let mut log_contents = String::new();
        for _ in 0..10 {
            log_file
                .read_to_string(&mut log_contents)
                .expect("failed to read log file");
            if log_contents.contains("Error encountered, waiting 2s before retrying") {
                found_backoff_message = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        assert!(found_backoff_message);
        assert!(log_contents.contains("Failed to parse block at index 1"));
    });
}

async fn set_fee_col_107(
    agent: &Agent,
    env: &RosettaTestingEnvironment,
    ledger_canister_id: &Principal,
    start_index: u64,
    prev_block_hash: Option<Vec<u8>>,
    fee_col: Option<Account>,
) -> (u64, Vec<u8>) {
    let mut builder = BlockBuilder::<Tokens>::new(start_index, start_index);
    if let Some(prev_block_hash) = prev_block_hash {
        builder = builder.with_parent_hash(prev_block_hash);
    }
    let fee_col_block = builder
        .with_btype(BTYPE_107.to_string())
        .fee_collector(fee_col, None, None, None)
        .build();
    let block_index = add_block(agent, ledger_canister_id, &fee_col_block)
        .await
        .expect("failed to add block");
    assert_eq!(block_index, Nat::from(start_index));

    let latest_rosetta_block = wait_for_rosetta_block(
        &env.rosetta_client,
        env.network_identifier.clone(),
        start_index,
    )
    .await
    .expect("Unable to call wait_for_rosetta_block");
    assert_eq!(latest_rosetta_block, start_index);

    (start_index + 1, fee_col_block.hash().to_vec())
}

async fn transfer_and_check_collected_fees(
    agent: &Agent,
    env: &RosettaTestingEnvironment,
    ledger_canister_id: &Principal,
    start_index: u64,
    prev_block_hash: Option<Vec<u8>>,
    legacy_fee_col: Account,
    expected_balances: Vec<(Account, u64)>,
) -> (u64, Vec<u8>) {
    let mut idx = start_index;
    let mut builder = BlockBuilder::new(idx, idx);
    if let Some(prev_block_hash) = prev_block_hash {
        builder = builder.with_parent_hash(prev_block_hash);
    }
    let mint = builder
        .with_fee(Tokens::from(1_u64))
        .with_fee_collector(legacy_fee_col)
        .mint(*TEST_ACCOUNT, Tokens::from(1_000_u64))
        .build();
    let block_index = add_block(agent, ledger_canister_id, &mint)
        .await
        .expect("failed to add block");
    assert_eq!(block_index, Nat::from(idx));
    idx += 1;

    let transfer = BlockBuilder::new(idx, idx)
        .with_parent_hash(mint.hash().to_vec())
        .with_fee_collector_block(start_index)
        .with_fee(Tokens::from(1_u64))
        .transfer(*TEST_ACCOUNT, *TEST_ACCOUNT, Tokens::from(1_u64))
        .build();
    let block_index = add_block(agent, ledger_canister_id, &transfer)
        .await
        .expect("failed to add block");
    assert_eq!(block_index, Nat::from(idx));
    idx += 1;

    let approve = BlockBuilder::new(idx, idx)
        .with_parent_hash(transfer.hash().to_vec())
        .with_fee_collector_block(start_index)
        .with_fee(Tokens::from(1_u64))
        .approve(*TEST_ACCOUNT, *TEST_ACCOUNT, Tokens::from(u64::MAX))
        .build();
    let block_index = add_block(agent, ledger_canister_id, &approve)
        .await
        .expect("failed to add block");
    assert_eq!(block_index, Nat::from(idx));
    idx += 1;

    let transfer_from = BlockBuilder::new(idx, idx)
        .with_parent_hash(approve.hash().to_vec())
        .with_fee(Tokens::from(1_u64))
        .transfer(*TEST_ACCOUNT, *TEST_ACCOUNT, Tokens::from(1_u64))
        .with_spender(*TEST_ACCOUNT)
        .build();
    let block_index = add_block(agent, ledger_canister_id, &transfer_from)
        .await
        .expect("failed to add block");
    assert_eq!(block_index, Nat::from(idx));

    for (account, balance) in expected_balances {
        assert_rosetta_balance(
            account,
            idx,
            balance,
            &env.rosetta_client,
            env.network_identifier.clone(),
        )
        .await;
    }

    (idx + 1, transfer_from.hash().to_vec())
}

#[test]
fn test_fee_collector_107() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_custom_ledger_wasm(icrc3_test_ledger())
        .build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;

        let agent = get_custom_agent(Arc::new(test_identity()), setup.port).await;

        let fc_legacy = Account {
            owner: PrincipalId::new_user_test_id(111).into(),
            subaccount: None,
        };

        let fc_107 = Account {
            owner: PrincipalId::new_user_test_id(107).into(),
            subaccount: None,
        };

        // There are 4 transactions with fees, but approve fees are not collected
        // by the legacy fee collector and transfer from does not specify
        // the fee collector or its index.
        let (block_index, block_hash) = transfer_and_check_collected_fees(
            &agent,
            &env,
            &env.icrc1_ledger_id,
            0,
            None,
            fc_legacy,
            [(fc_legacy, 2), (fc_107, 0)].to_vec(),
        )
        .await;

        let fee_col_block_index = block_index;
        let (block_index, block_hash) = set_fee_col_107(
            &agent,
            &env,
            &env.icrc1_ledger_id,
            block_index,
            Some(block_hash),
            Some(fc_107),
        )
        .await;

        let second_round_start = block_index;
        // The 107 fee collector should collect all 4 fees.
        let (block_index, block_hash) = transfer_and_check_collected_fees(
            &agent,
            &env,
            &env.icrc1_ledger_id,
            block_index,
            Some(block_hash),
            fc_legacy,
            [(fc_legacy, 2), (fc_107, 4)].to_vec(),
        )
        .await;

        // Verify blocks via Rosetta's /block endpoint.

        // Fee collector block (ICRC-107): single FEE_COLLECTOR operation, no account/amount.
        let block_response = env
            .rosetta_client
            .block(
                env.network_identifier.clone(),
                PartialBlockIdentifier {
                    hash: None,
                    index: Some(fee_col_block_index),
                },
            )
            .await
            .expect("Failed to get fee collector block from Rosetta");
        let fc_block = block_response
            .block
            .expect("Fee collector block should be present");
        let fc_ops = &fc_block.transactions[0].operations;
        assert_eq!(fc_ops.len(), 1);
        assert_eq!(fc_ops[0].type_, OperationType::FeeCollector.to_string());
        assert_eq!(fc_ops[0].status.as_deref(), Some(STATUS_COMPLETED));
        assert!(fc_ops[0].account.is_none());
        assert!(fc_ops[0].amount.is_none());
        let fc_block_meta = BlockMetadata::try_from(fc_block.metadata)
            .expect("Failed to parse fee collector block metadata");
        assert_eq!(fc_block_meta.btype.as_deref(), Some("107feecol"));
        let fc_op_meta = FeeCollectorMetadata::try_from(fc_ops[0].metadata.clone().unwrap())
            .expect("Failed to parse fee collector operation metadata");
        assert_eq!(fc_op_meta.fee_collector, Some(fc_107));

        // Mint block: MINT operation with positive amount, FEE operation with negative amount.
        let block_response = env
            .rosetta_client
            .block(
                env.network_identifier.clone(),
                PartialBlockIdentifier {
                    hash: None,
                    index: Some(second_round_start),
                },
            )
            .await
            .expect("Failed to get mint block from Rosetta");
        let mint_block = block_response.block.expect("Mint block should be present");
        let mint_ops = &mint_block.transactions[0].operations;
        assert_eq!(mint_ops.len(), 2);
        assert_eq!(mint_ops[0].type_, OperationType::Mint.to_string());
        assert_eq!(mint_ops[0].status.as_deref(), Some(STATUS_COMPLETED));
        assert!(mint_ops[0].account.is_some());
        assert_eq!(mint_ops[0].amount.as_ref().unwrap().value, "1000");
        assert_eq!(mint_ops[1].type_, OperationType::Fee.to_string());
        assert_eq!(mint_ops[1].amount.as_ref().unwrap().value, "-1");
        let mint_block_meta = BlockMetadata::try_from(mint_block.metadata)
            .expect("Failed to parse mint block metadata");
        assert!(mint_block_meta.fee_collector.is_some());

        // Transfer block: two TRANSFER operations (positive/negative) and a FEE operation.
        let block_response = env
            .rosetta_client
            .block(
                env.network_identifier.clone(),
                PartialBlockIdentifier {
                    hash: None,
                    index: Some(second_round_start + 1),
                },
            )
            .await
            .expect("Failed to get transfer block from Rosetta");
        let transfer_block = block_response
            .block
            .expect("Transfer block should be present");
        let transfer_ops = &transfer_block.transactions[0].operations;
        assert_eq!(transfer_ops.len(), 3);
        assert_eq!(transfer_ops[0].type_, OperationType::Transfer.to_string());
        assert_eq!(transfer_ops[0].status.as_deref(), Some(STATUS_COMPLETED));
        assert_eq!(transfer_ops[0].amount.as_ref().unwrap().value, "1");
        assert_eq!(transfer_ops[1].type_, OperationType::Transfer.to_string());
        assert_eq!(transfer_ops[1].amount.as_ref().unwrap().value, "-1");
        assert_eq!(transfer_ops[2].type_, OperationType::Fee.to_string());
        assert_eq!(transfer_ops[2].amount.as_ref().unwrap().value, "-1");
        let transfer_block_meta = BlockMetadata::try_from(transfer_block.metadata)
            .expect("Failed to parse transfer block metadata");
        assert_eq!(
            transfer_block_meta.fee_collector_block_index,
            Some(second_round_start)
        );

        // Approve block: APPROVE, SPENDER, and FEE operations.
        let block_response = env
            .rosetta_client
            .block(
                env.network_identifier.clone(),
                PartialBlockIdentifier {
                    hash: None,
                    index: Some(second_round_start + 2),
                },
            )
            .await
            .expect("Failed to get approve block from Rosetta");
        let approve_block = block_response
            .block
            .expect("Approve block should be present");
        let approve_ops = &approve_block.transactions[0].operations;
        assert_eq!(approve_ops.len(), 3);
        assert_eq!(approve_ops[0].type_, OperationType::Approve.to_string());
        assert_eq!(approve_ops[0].status.as_deref(), Some(STATUS_COMPLETED));
        assert_eq!(approve_ops[1].type_, OperationType::Spender.to_string());
        assert_eq!(approve_ops[2].type_, OperationType::Fee.to_string());
        assert_eq!(approve_ops[2].amount.as_ref().unwrap().value, "-1");

        // TransferFrom block: two TRANSFER operations, SPENDER, and FEE operations.
        let block_response = env
            .rosetta_client
            .block(
                env.network_identifier.clone(),
                PartialBlockIdentifier {
                    hash: None,
                    index: Some(second_round_start + 3),
                },
            )
            .await
            .expect("Failed to get transfer_from block from Rosetta");
        let xfer_from_block = block_response
            .block
            .expect("TransferFrom block should be present");
        let xfer_from_ops = &xfer_from_block.transactions[0].operations;
        assert_eq!(xfer_from_ops.len(), 4);
        assert_eq!(xfer_from_ops[0].type_, OperationType::Transfer.to_string());
        assert_eq!(xfer_from_ops[0].amount.as_ref().unwrap().value, "1");
        assert_eq!(xfer_from_ops[1].type_, OperationType::Transfer.to_string());
        assert_eq!(xfer_from_ops[1].amount.as_ref().unwrap().value, "-1");
        assert_eq!(xfer_from_ops[2].type_, OperationType::Spender.to_string());
        assert_eq!(xfer_from_ops[3].type_, OperationType::Fee.to_string());
        assert_eq!(xfer_from_ops[3].amount.as_ref().unwrap().value, "-1");

        let (block_index, block_hash) = set_fee_col_107(
            &agent,
            &env,
            &env.icrc1_ledger_id,
            block_index,
            Some(block_hash),
            None,
        )
        .await;

        // Fee collector was set to None, no fees should be collected.
        let (block_index, block_hash) = transfer_and_check_collected_fees(
            &agent,
            &env,
            &env.icrc1_ledger_id,
            block_index,
            Some(block_hash),
            fc_legacy,
            [(fc_legacy, 2), (fc_107, 4)].to_vec(),
        )
        .await;

        let fc_107_new = Account {
            owner: PrincipalId::new_user_test_id(108).into(),
            subaccount: None,
        };

        let (block_index, block_hash) = set_fee_col_107(
            &agent,
            &env,
            &env.icrc1_ledger_id,
            block_index,
            Some(block_hash),
            Some(fc_107_new),
        )
        .await;

        // The new fee collector should collect all fees.
        transfer_and_check_collected_fees(
            &agent,
            &env,
            &env.icrc1_ledger_id,
            block_index,
            Some(block_hash),
            fc_legacy,
            [(fc_legacy, 2), (fc_107, 4), (fc_107_new, 4)].to_vec(),
        )
        .await;
    });
}

const NUM_BLOCKS: u64 = 6;
async fn verify_unrecognized_block_handling(setup: &Setup, bad_block_index: u64) {
    let mut log_file = NamedTempFile::new().expect("failed to create a temp file");

    let env = RosettaTestingEnvironmentBuilder::new(setup)
        .with_log_file_path(log_file.path().to_str().unwrap().to_string())
        .build()
        .await;

    let agent = get_custom_agent(Arc::new(test_identity()), setup.port).await;

    let mut parent_hash = None;
    for i in 0..NUM_BLOCKS {
        let block = if let Some(parent_hash) = parent_hash {
            BlockBuilder::new(i, i)
                .with_parent_hash(parent_hash)
                .mint(*TEST_ACCOUNT, Tokens::from(1_u64))
                .build()
        } else {
            BlockBuilder::new(i, i)
                .mint(*TEST_ACCOUNT, Tokens::from(1_u64))
                .build()
        };
        let block = if i == bad_block_index {
            let mut bad_block = match block {
                ICRC3Value::Map(btree_map) => btree_map,
                _ => panic!("block should be a map"),
            };
            bad_block.insert("unknown_key".to_string(), ICRC3Value::Nat(Nat::from(0_u64)));
            ICRC3Value::Map(bad_block)
        } else {
            block
        };

        parent_hash = Some(block.clone().hash().to_vec());
        let block_index = add_block(&agent, &env.icrc1_ledger_id, &block)
            .await
            .expect("failed to add block");
        assert_eq!(block_index, Nat::from(i));
    }

    let mut found_backoff_message = false;
    for _ in 0..30 {
        let mut log_contents = String::new();
        log_file
            .read_to_string(&mut log_contents)
            .expect("failed to read log file");
        if log_contents.contains(&format!("Invalid block at index {bad_block_index}")) {
            found_backoff_message = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert!(found_backoff_message);
}

#[test]
fn test_unrecognized_fields_error_middle_block() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_custom_ledger_wasm(icrc3_test_ledger())
        .build();

    rt.block_on(verify_unrecognized_block_handling(&setup, 3));
}

#[test]
fn test_unrecognized_fields_error_last_block() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_custom_ledger_wasm(icrc3_test_ledger())
        .build();

    rt.block_on(verify_unrecognized_block_handling(&setup, NUM_BLOCKS - 1));
}

#[test]
fn test_metrics_with_unrecognized_blocks() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_custom_ledger_wasm(icrc3_test_ledger())
        .build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;

        let agent = get_custom_agent(Arc::new(test_identity()), setup.port).await;

        let block0 = BlockBuilder::new(0, 1000)
            .mint(*TEST_ACCOUNT, Tokens::from(1_000_u64))
            .build();
        let block_index = add_block(&agent, &env.icrc1_ledger_id, &block0)
            .await
            .expect("failed to add block");
        assert_eq!(block_index, Nat::from(0_u64));

        let block_index =
            wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0)
                .await
                .unwrap();
        assert_eq!(block_index, 0);

        let metrics = env
            .rosetta_client
            .metrics()
            .await
            .expect("should return metrics");

        let rosetta_synched_block_height =
            metrics_gauge_value(&metrics, "rosetta_synched_block_height")
                .expect("should export rosetta_synched_block_height metric");
        assert_eq!(rosetta_synched_block_height as u64, block_index);
        let rosetta_verified_block_height =
            metrics_gauge_value(&metrics, "rosetta_verified_block_height")
                .expect("should export rosetta_verified_block_height metric");
        assert_eq!(rosetta_verified_block_height as u64, block_index);
        let rosetta_target_block_height =
            metrics_gauge_value(&metrics, "rosetta_target_block_height")
                .expect("should export rosetta_target_block_height metric");
        assert_eq!(rosetta_target_block_height as u64, block_index);

        let block1 = ICRC3Value::Text("invalid block".to_string());
        let bad_block_index = add_block(&agent, &env.icrc1_ledger_id, &block1)
            .await
            .expect("failed to add block");
        assert_eq!(bad_block_index, Nat::from(1_u64));

        let await_updated_metrics = async || {
            const MAX_RETRIES: usize = 10;
            let mut retries = 0;
            loop {
                let metrics = env
                    .rosetta_client
                    .metrics()
                    .await
                    .expect("should return metrics");

                let rosetta_target_block_height =
                    metrics_gauge_value(&metrics, "rosetta_target_block_height")
                        .expect("should export rosetta_target_block_height metric");

                if rosetta_target_block_height as u64 == bad_block_index {
                    return metrics;
                } else {
                    assert!(
                        retries < MAX_RETRIES,
                        "rosetta did not pick up the bad block after {MAX_RETRIES} retries"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    retries += 1;
                }
            }
        };
        let bad_metrics = await_updated_metrics().await;

        // The synced block height is only updated when a block is retrieved successfully from the
        // ledger, and added to the Rosetta DB. Unrecognized blocks are not stored to disk, so the
        // following metrics will not be updated.
        let rosetta_synched_block_height =
            metrics_gauge_value(&bad_metrics, "rosetta_synched_block_height")
                .expect("should export rosetta_synched_block_height metric");
        assert_eq!(rosetta_synched_block_height as u64, block_index);
        let rosetta_verified_block_height =
            metrics_gauge_value(&bad_metrics, "rosetta_verified_block_height")
                .expect("should export rosetta_verified_block_height metric");
        assert_eq!(rosetta_verified_block_height as u64, block_index);
    });
}

#[test]
fn test_account_balance() {
    let mut runner = TestRunner::new(TestRunnerConfig {
        max_shrink_iters: 0,
        cases: *NUM_TEST_CASES,
        ..Default::default()
    });

    runner
        .run(
            &(valid_transactions_strategy(
                (*MINTING_IDENTITY).clone(),
                DEFAULT_TRANSFER_FEE,
                50,
                SystemTime::now(),
            )
            .no_shrink()),
            |args_with_caller| {
                let rt = Runtime::new().unwrap();
                let setup = Setup::builder().build();

                rt.block_on(async {
                    let env = RosettaTestingEnvironmentBuilder::new(&setup)
                        .with_args_with_caller(args_with_caller.clone())
                        .build()
                        .await;
                    wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0)
                        .await;

                    // Keep track of the account balances
                    let mut accounts_balances: HashMap<Account, u64> = HashMap::new();

                    let current_index = env
                        .rosetta_client
                        .network_status(env.network_identifier.clone())
                        .await
                        .expect("Unable to call network_status")
                        .current_block_identifier
                        .index;

                    // We start at the block index before any transactions were created by the strategy
                    let mut block_start_index = current_index - args_with_caller.len() as u64 + 1;

                    let mut all_involved_accounts = HashSet::new();

                    #[allow(clippy::explicit_counter_loop)]
                    for ArgWithCaller {
                        caller,
                        arg,
                        principal_to_basic_identity: _,
                    } in args_with_caller.iter()
                    {
                        let sender_principal = caller.sender().unwrap();
                        let mut involved_accounts = vec![];
                        match arg {
                            LedgerEndpointArg::ApproveArg(ApproveArgs {
                                from_subaccount,
                                spender,
                                ..
                            }) => {
                                let from = Account {
                                    owner: sender_principal,
                                    subaccount: *from_subaccount,
                                };

                                // We are not interested in collisions with the minting account
                                if from != setup.minting_account {
                                    accounts_balances.entry(from).and_modify(|balance| {
                                        *balance -= DEFAULT_TRANSFER_FEE;
                                    });
                                    involved_accounts.push(from);
                                }
                                if *spender != setup.minting_account {
                                    accounts_balances.entry(*spender).or_insert(0);
                                    involved_accounts.push(*spender);
                                }
                            }
                            LedgerEndpointArg::TransferArg(TransferArg {
                                from_subaccount,
                                to,
                                amount,
                                ..
                            }) => {
                                let from = Account {
                                    owner: sender_principal,
                                    subaccount: *from_subaccount,
                                };

                                // For Mint transactions we do not keep track of the balance of the minter
                                if from != setup.minting_account {
                                    accounts_balances.entry(from).and_modify(|balance| {
                                        *balance -= amount.0.to_u64().unwrap();
                                        // If the transfer is a burn no transfer fee should be deducted
                                        if *to != setup.minting_account {
                                            *balance -= DEFAULT_TRANSFER_FEE;
                                        }
                                    });
                                    involved_accounts.push(from);
                                }
                                if *to != setup.minting_account {
                                    accounts_balances
                                        .entry(*to)
                                        .and_modify(|balance| {
                                            *balance += amount.0.to_u64().unwrap();
                                        })
                                        .or_insert(amount.0.to_u64().unwrap());
                                    involved_accounts.push(*to);
                                }
                            }
                            LedgerEndpointArg::TransferFromArg(TransferFromArgs {
                                from,
                                to,
                                amount,
                                ..
                            }) => {
                                // For TransferFrom we always deduct the transfer fee. TransferFrom
                                // from or to the minter account is not allowed, so we do not need
                                // to check for it.
                                accounts_balances.entry(*from).and_modify(|balance| {
                                    *balance -= amount.0.to_u64().unwrap();
                                    *balance -= DEFAULT_TRANSFER_FEE;
                                });
                                involved_accounts.push(*from);

                                accounts_balances
                                    .entry(*to)
                                    .and_modify(|balance| {
                                        *balance += amount.0.to_u64().unwrap();
                                    })
                                    .or_insert(amount.0.to_u64().unwrap());
                                involved_accounts.push(*to);
                            }
                        };

                        for account in involved_accounts {
                            all_involved_accounts.insert(account);
                            assert_rosetta_balance(
                                account,
                                block_start_index,
                                *accounts_balances.get(&account).unwrap(),
                                &env.rosetta_client,
                                env.network_identifier.clone(),
                            )
                            .await;
                        }

                        block_start_index += 1;
                    }

                    // Assert that the current balance on the ledger is the same as that of icrc rosetta
                    for account in all_involved_accounts.into_iter() {
                        let ledger_balance = env
                            .icrc1_agent
                            .balance_of(account, icrc_ledger_agent::CallMode::Query)
                            .await
                            .unwrap()
                            .0
                            .to_u64()
                            .unwrap();
                        let current_block_index = env
                            .rosetta_client
                            .network_status(env.network_identifier.clone())
                            .await
                            .expect("Unable to call network_status")
                            .current_block_identifier
                            .index;
                        assert_rosetta_balance(
                            account,
                            current_block_index,
                            ledger_balance,
                            &env.rosetta_client,
                            env.network_identifier.clone(),
                        )
                        .await;
                    }
                });
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn test_continuous_block_sync() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder().build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        // The empty test ledger has 1 block at index 0 - mint to the test identity.
        let mut last_block_idx_start = 0;

        let args = TransferArg {
            from_subaccount: None,
            to: *TEST_ACCOUNT,
            fee: Some(DEFAULT_TRANSFER_FEE.into()),
            amount: 1_u64.into(),
            memo: None,
            created_at_time: None,
        };

        for blocks in 1..6 {
            for i in 0..blocks {
                let block_index = env
                    .icrc1_agent
                    .transfer(args.clone())
                    .await
                    .expect("sending transfer failed")
                    .expect("transfer resulted in an error");
                assert_eq!(block_index, last_block_idx_start + i + 1);
            }

            let last_block_idx = wait_for_rosetta_block(
                &env.rosetta_client,
                env.network_identifier.clone(),
                last_block_idx_start + blocks,
            )
            .await;

            assert_eq!(
                last_block_idx,
                Some(last_block_idx_start + blocks),
                "Rosetta did not sync the last block!"
            );

            last_block_idx_start = last_block_idx.expect("Last block not found");
        }
    });
}

#[test]
fn test_construction_submit() {
    let mut runner = TestRunner::new(TestRunnerConfig {
        max_shrink_iters: 0,
        cases: *NUM_TEST_CASES,
        ..Default::default()
    });

    runner
        .run(
            &(valid_transactions_strategy(
                MINTING_IDENTITY.clone(),
                DEFAULT_TRANSFER_FEE,
                50,
                SystemTime::now(),
            )
            .no_shrink(),),
            |(args_with_caller,)| {
                let rt = Runtime::new().unwrap();
                let setup = Setup::builder().build();

                rt.block_on(async {
                    let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;
                    wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0)
                        .await;

                    for arg_with_caller in args_with_caller.into_iter() {
                        let currency = Currency {
                            symbol: DEFAULT_TOKEN_SYMBOL.to_owned(),
                            decimals: DEFAULT_DECIMAL_PLACES as u32,
                            metadata: None,
                        };
                        let icrc1_transaction: ic_icrc1::Transaction<U256> =
                            arg_with_caller.to_transaction(setup.minting_account);
                        let fee = match icrc1_transaction.operation {
                            ic_icrc1::Operation::Transfer { fee, .. } => fee,
                            ic_icrc1::Operation::Approve { fee, .. } => fee,
                            ic_icrc1::Operation::Mint { .. } => None,
                            ic_icrc1::Operation::Burn { .. } => None,
                            ic_icrc1::Operation::FeeCollector { .. } => None,
                            ic_icrc1::Operation::AuthorizedMint { .. }
                            | ic_icrc1::Operation::AuthorizedBurn { .. } => None,
                        };

                        // Rosetta does not support mint and burn operations
                        // To keep the balances in sync we need to call the ledger agent directly and then go to the next iteration of args with caller
                        if matches!(
                            icrc1_transaction.operation,
                            ic_icrc1::Operation::Mint { .. }
                                | ic_icrc1::Operation::Burn { .. }
                                | ic_icrc1::Operation::AuthorizedMint { .. }
                                | ic_icrc1::Operation::AuthorizedBurn { .. }
                        ) {
                            let caller_agent = Icrc1Agent {
                                agent: get_custom_agent(arg_with_caller.caller.clone(), setup.port)
                                    .await,
                                ledger_canister_id: env.icrc1_ledger_id,
                            };
                            match arg_with_caller.arg {
                                LedgerEndpointArg::TransferArg(transfer_arg) => caller_agent
                                    .transfer(transfer_arg.clone())
                                    .await
                                    .unwrap()
                                    .unwrap()
                                    .0
                                    .to_u64()
                                    .unwrap(),
                                _ => panic!("Expected TransferArg for Mint and Burns"),
                            };
                            continue;
                        }

                        let rosetta_core_operations = icrc1_operation_to_rosetta_core_operations(
                            icrc1_transaction.operation.clone().into(),
                            currency.clone(),
                            fee.map(|fee| fee.into()),
                        )
                        .unwrap();

                        let expected_balances = match icrc1_transaction.operation {
                            ic_icrc1::Operation::Transfer {
                                from,
                                to,
                                amount,
                                spender,
                                ..
                            } => {
                                let mut account_balances = HashMap::new();
                                let from_balance = env
                                    .icrc1_agent
                                    .balance_of(from, CallMode::Query)
                                    .await
                                    .unwrap();
                                let to_balance = env
                                    .icrc1_agent
                                    .balance_of(to, CallMode::Query)
                                    .await
                                    .unwrap();
                                account_balances.insert(
                                    from,
                                    from_balance
                                        - Nat::from(amount)
                                        - Nat::from(DEFAULT_TRANSFER_FEE),
                                );
                                account_balances.insert(to, to_balance + Nat::from(amount));
                                if let Some(spender) = spender {
                                    let spender_balance = env
                                        .icrc1_agent
                                        .balance_of(spender, CallMode::Query)
                                        .await
                                        .unwrap();
                                    account_balances.insert(spender, spender_balance);
                                }
                                account_balances
                            }
                            ic_icrc1::Operation::Approve { from, spender, .. } => {
                                let mut account_balances = HashMap::new();
                                let from_balance = env
                                    .icrc1_agent
                                    .balance_of(from, CallMode::Query)
                                    .await
                                    .unwrap();
                                let spender_balance = env
                                    .icrc1_agent
                                    .balance_of(spender, CallMode::Query)
                                    .await
                                    .unwrap();
                                account_balances
                                    .insert(from, from_balance - Nat::from(DEFAULT_TRANSFER_FEE));
                                account_balances.insert(spender, spender_balance);
                                account_balances
                            }
                            _ => panic!("Mint and Burn operations are not supported"),
                        };

                        env.rosetta_client
                            .make_submit_and_wait_for_transaction(
                                &arg_with_caller.caller,
                                env.network_identifier.clone(),
                                rosetta_core_operations.clone(),
                                None,
                                None,
                            )
                            .await
                            .unwrap();
                        for (account, expected_balance) in expected_balances.into_iter() {
                            let actual_balance = env
                                .icrc1_agent
                                .balance_of(account, CallMode::Query)
                                .await
                                .unwrap();
                            assert_eq!(actual_balance, expected_balance);
                        }
                    }
                    Ok(())
                })
            },
        )
        .unwrap();
}

#[test]
fn test_rosetta_client_construction_api_flow() {
    let sender_keypair = Secp256k1KeyPair::generate(0);
    let receiver_keypair = Secp256k1KeyPair::generate(1);
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_initial_balance(
            sender_keypair.generate_principal_id().unwrap().0,
            1_000_000_000_000_u64,
        )
        .build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;

        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        // Test the transfer functionality of the rosetta client
        let transfer_amount: Nat = 1_000_000_000_u64.into();

        let operations = env
            .rosetta_client
            .build_transfer_operations(
                &sender_keypair,
                None,
                receiver_keypair.generate_principal_id().unwrap().0.into(),
                transfer_amount.clone(),
                env.network_identifier.clone(),
            )
            .await
            .unwrap();

        let balance_before_transfer = env
            .icrc1_agent
            .balance_of(
                sender_keypair.generate_principal_id().unwrap().0.into(),
                CallMode::Query,
            )
            .await
            .unwrap();

        env.rosetta_client
            .make_submit_and_wait_for_transaction(
                &sender_keypair,
                env.network_identifier.clone(),
                operations,
                None,
                None,
            )
            .await
            .unwrap();

        let current_balance = env
            .icrc1_agent
            .balance_of(
                sender_keypair.generate_principal_id().unwrap().0.into(),
                CallMode::Query,
            )
            .await
            .unwrap();

        assert_eq!(
            current_balance,
            balance_before_transfer - Nat::from(DEFAULT_TRANSFER_FEE) - transfer_amount
        );

        // Test the approve functionality of the rosetta client
        let approve_amount: Nat = 1_000_000_000_u64.into();

        let operations = env
            .rosetta_client
            .build_approve_operations(
                &sender_keypair,
                None,
                receiver_keypair.generate_principal_id().unwrap().0.into(),
                approve_amount.clone(),
                None,
                env.network_identifier.clone(),
                None,
            )
            .await
            .unwrap();

        let balance_before_approve = env
            .icrc1_agent
            .balance_of(
                sender_keypair.generate_principal_id().unwrap().0.into(),
                CallMode::Query,
            )
            .await
            .unwrap();

        env.rosetta_client
            .make_submit_and_wait_for_transaction(
                &sender_keypair,
                env.network_identifier.clone(),
                operations,
                None,
                None,
            )
            .await
            .unwrap();

        let current_balance = env
            .icrc1_agent
            .balance_of(
                sender_keypair.generate_principal_id().unwrap().0.into(),
                CallMode::Query,
            )
            .await
            .unwrap();

        assert_eq!(
            current_balance,
            balance_before_approve - Nat::from(DEFAULT_TRANSFER_FEE)
        );
    });
}

#[test]
fn test_rosetta_client_binary() {
    let sender_keypair = EdKeypair::generate(0);
    let receiver_keypair = EdKeypair::generate(1);

    let sender_account = Account {
        owner: sender_keypair.generate_principal_id().unwrap().0,
        subaccount: Some([1; 32]),
    };
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_initial_balance(sender_account, 1_000_000_000_000_u64)
        .build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        // Test the transfer functionality of the rosetta client binary
        let transfer_amount: Nat = 1_000_000_000_u64.into();

        let balance_before_transfer = env
            .icrc1_agent
            .balance_of(sender_account, CallMode::Query)
            .await
            .unwrap();

        let rosetta_client_args =
            RosettaClientArgsBuilder::new(env.rosetta_client.url.clone().to_string(), "transfer")
                .with_to_account(receiver_keypair.generate_principal_id().unwrap().0.into())
                .with_from_subaccount(sender_account.subaccount.map(|s| s.to_vec()).unwrap())
                .with_amount(transfer_amount.clone())
                .build();

        make_transaction_with_rosetta_client_binary(
            &rosetta_client_bin(),
            rosetta_client_args,
            sender_keypair.to_pem(),
        )
        .await
        .unwrap();

        let current_balance = env
            .icrc1_agent
            .balance_of(sender_account, CallMode::Query)
            .await
            .unwrap();

        assert_eq!(
            current_balance,
            balance_before_transfer - Nat::from(DEFAULT_TRANSFER_FEE) - transfer_amount
        );

        // Test the approve functionality of the rosetta client binary
        let approve_amount: Nat = 1_000_000_000_u64.into();

        let balance_before_approve = env
            .icrc1_agent
            .balance_of(sender_account, CallMode::Query)
            .await
            .unwrap();

        let rosetta_client_args =
            RosettaClientArgsBuilder::new(env.rosetta_client.url.clone().to_string(), "approve")
                .with_spender_account(receiver_keypair.generate_principal_id().unwrap().0.into())
                .with_from_subaccount(sender_account.subaccount.map(|s| s.to_vec()).unwrap())
                .with_allowance(approve_amount.clone())
                .with_memo(b"test_bytes".to_vec())
                .build();

        make_transaction_with_rosetta_client_binary(
            &rosetta_client_bin(),
            rosetta_client_args,
            sender_keypair.to_pem(),
        )
        .await
        .unwrap();

        let current_balance = env
            .icrc1_agent
            .balance_of(sender_account, CallMode::Query)
            .await
            .unwrap();

        assert_eq!(
            current_balance,
            balance_before_approve - Nat::from(DEFAULT_TRANSFER_FEE)
        );
    });
}

#[test]
fn test_rosetta_transfer_from() {
    let from_keypair = EdKeypair::generate(0);
    let to_keypair = EdKeypair::generate(1);
    let spender_keypair = EdKeypair::generate(2);

    let spender_account = Account {
        owner: spender_keypair.generate_principal_id().unwrap().0,
        subaccount: Some([1; 32]),
    };
    let from_account = Account {
        owner: from_keypair.generate_principal_id().unwrap().0,
        subaccount: Some([2; 32]),
    };
    let to_account = Account {
        owner: to_keypair.generate_principal_id().unwrap().0,
        subaccount: Some([3; 32]),
    };
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_initial_balance(from_account, 1_000_000_000_000_u64)
        .build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;
        wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0).await;

        // Approve a certain amount to the spender so we can then transfer some of the approved amount
        let approve_amount: Nat = 1_000_000_000_u64.into();

        let rosetta_client_args =
            RosettaClientArgsBuilder::new(env.rosetta_client.url.clone().to_string(), "approve")
                .with_spender_account(spender_account)
                .with_from_subaccount(from_account.subaccount.map(|s| s.to_vec()).unwrap())
                .with_allowance(approve_amount.clone())
                .build();

        make_transaction_with_rosetta_client_binary(
            &rosetta_client_bin(),
            rosetta_client_args,
            from_keypair.to_pem(),
        )
        .await
        .unwrap();

        // Test the transfer from functionality of the rosetta client binary
        let transfer_amount: Nat = 1_000_000_u64.into();

        let balance_before_transfer = env
            .icrc1_agent
            .balance_of(from_account, CallMode::Query)
            .await
            .unwrap();

        let rosetta_client_args = RosettaClientArgsBuilder::new(
            env.rosetta_client.url.clone().to_string(),
            "transfer-from",
        )
        .with_to_account(to_account)
        .with_from_account(from_account)
        .with_spender_subaccount(spender_account.subaccount.map(|s| s.to_vec()).unwrap())
        .with_amount(transfer_amount.clone())
        .build();

        make_transaction_with_rosetta_client_binary(
            &rosetta_client_bin(),
            rosetta_client_args,
            spender_keypair.to_pem(),
        )
        .await
        .unwrap();

        let current_balance = env
            .icrc1_agent
            .balance_of(from_account, CallMode::Query)
            .await
            .unwrap();

        assert_eq!(
            current_balance,
            balance_before_transfer - Nat::from(DEFAULT_TRANSFER_FEE) - transfer_amount.clone()
        );

        let balance_receiver = env
            .icrc1_agent
            .balance_of(to_account, CallMode::Query)
            .await
            .unwrap();

        assert_eq!(balance_receiver, transfer_amount);
    });
}

#[test]
fn test_search_transactions() {
    let mut runner = TestRunner::new(TestRunnerConfig {
        max_shrink_iters: 0,
        cases: *NUM_TEST_CASES,
        ..Default::default()
    });

    runner
        .run(
            &(valid_transactions_strategy(
                (*MINTING_IDENTITY).clone(),
                DEFAULT_TRANSFER_FEE,
                50,
                SystemTime::now(),
            )
            .no_shrink()),
            |args_with_caller| {
                let rt = Runtime::new().unwrap();
                let setup = Setup::builder().build();

                rt.block_on(async {
                    let env = RosettaTestingEnvironmentBuilder::new(&setup)
                        .with_args_with_caller(args_with_caller.clone())
                        .build()
                        .await;
                    wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0)
                        .await;

                    if !args_with_caller.is_empty() {
                        let rosetta_blocks = get_rosetta_blocks_from_icrc1_ledger(
                            env.icrc1_agent,
                            0,
                            *MAX_BLOCKS_PER_REQUEST,
                        )
                        .await;

                        let transaction_identifier = rosetta_blocks
                            .first()
                            .unwrap()
                            .clone()
                            .get_transaction_identifier();

                        let search_transactions_request = SearchTransactionsRequest {
                            network_identifier: env.network_identifier.clone(),
                            transaction_identifier: Some(transaction_identifier.clone()),
                            ..Default::default()
                        };

                        let search_transactions_response = env
                            .rosetta_client
                            .search_transactions(&search_transactions_request)
                            .await
                            .expect("Unable to call search_transactions");

                        search_transactions_response
                            .transactions
                            .iter()
                            .for_each(|transaction| {
                                assert_eq!(
                                    transaction.transaction.transaction_identifier,
                                    transaction_identifier
                                );
                            });
                    }

                    Ok(())
                })
            },
        )
        .unwrap()
}

#[cfg(not(target_os = "macos"))]
#[test]
fn test_cli_data() {
    let mut runner = TestRunner::new(TestRunnerConfig {
        max_shrink_iters: 0,
        cases: *NUM_TEST_CASES,
        ..Default::default()
    });
    runner
        .run(
            &(valid_transactions_strategy(
                (*MINTING_IDENTITY).clone(),
                DEFAULT_TRANSFER_FEE,
                *MAX_NUM_GENERATED_BLOCKS,
                SystemTime::now(),
            )
            .no_shrink()),
            |args_with_caller| {
                // Create a tokio environment to conduct async calls
                let rt = Runtime::new().unwrap();
                let setup = Setup::builder().build();

                // Wrap async calls in a blocking Block
                rt.block_on(async {
                    let env = RosettaTestingEnvironmentBuilder::new(&setup)
                        .with_args_with_caller(args_with_caller.clone())
                        .build()
                        .await;
                    wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0)
                        .await;

                    let output = Command::new(rosetta_cli())
                        .args([
                            "check:data",
                            "--configuration-file",
                            local("tests/rosetta-cli_data_test.json").as_str(),
                            "--online-url",
                            &format!("http://0.0.0.0:{}", env._rosetta_context.port),
                        ])
                        .output()
                        .expect("failed to execute rosetta-cli");

                    assert!(
                        output.status.success(),
                        "rosetta-cli did not finish successfully: {},/\
                        \n\n--------------------------\nstdout: {}, \
                        \n\n--------------------------\nstderr: {}",
                        output.status,
                        String::from_utf8(output.stdout).unwrap(),
                        String::from_utf8(output.stderr).unwrap()
                    );
                });
                Ok(())
            },
        )
        .unwrap();
}

#[ignore]
#[test]
fn test_cli_construction() {
    let mut runner = TestRunner::new(TestRunnerConfig {
        max_shrink_iters: 0,
        cases: *NUM_TEST_CASES,
        ..Default::default()
    });
    runner
        .run(
            &(valid_transactions_strategy(
                (*MINTING_IDENTITY).clone(),
                DEFAULT_TRANSFER_FEE,
                *MAX_NUM_GENERATED_BLOCKS,
                SystemTime::now(),
            )
            .no_shrink()),
            |args_with_caller| {
                // Create a tokio environment to conduct async calls
                let rt = Runtime::new().unwrap();
                let setup = Setup::builder().build();

                // Wrap async calls in a blocking Block
                rt.block_on(async {
                    let env = RosettaTestingEnvironmentBuilder::new(&setup)
                        .with_args_with_caller(args_with_caller.clone())
                        .build()
                        .await;
                    wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0)
                        .await;

                    let mut args = TransferArg {
                        from_subaccount: None,
                        to: *TEST_ACCOUNT,
                        fee: Some(DEFAULT_TRANSFER_FEE.into()),
                        amount: 1_000_000_000_u64.into(),
                        memo: None,
                        created_at_time: None,
                    };

                    let block_index = env
                        .rosetta_client
                        .network_status(env.network_identifier.clone())
                        .await
                        .expect("failed to get the last block index")
                        .current_block_identifier
                        .index;

                    const NUM_ACCOUNTS: u64 = 7;

                    // Fund the accounts from rosetta-cli_construction_test.json
                    // The accounts are created from seed 1-7.
                    for seed in 1..NUM_ACCOUNTS + 1 {
                        let key_pair = EdKeypair::generate(seed);
                        let account: Account = key_pair
                            .generate_principal_id()
                            .expect("failed to get principal")
                            .0
                            .into();
                        args.to = account;

                        env.icrc1_agent
                            .transfer(args.clone())
                            .await
                            .expect("sending transfer failed")
                            .expect("transfer resulted in an error");
                    }

                    let new_block_index = wait_for_rosetta_block(
                        &env.rosetta_client,
                        env.network_identifier.clone(),
                        block_index + NUM_ACCOUNTS,
                    )
                    .await
                    .unwrap();

                    if new_block_index < block_index + NUM_ACCOUNTS {
                        panic!("failed to sync the funding transactions");
                    }

                    let output = Command::new(rosetta_cli())
                        .args([
                            "check:construction",
                            "--configuration-file",
                            local("tests/rosetta-cli_construction_test.json").as_str(),
                            "--online-url",
                            &format!("http://0.0.0.0:{}", env._rosetta_context.port),
                            "--offline-url",
                            &format!("http://0.0.0.0:{}", env._rosetta_context.port),
                        ])
                        .output()
                        .expect("failed to execute rosetta-cli");

                    assert!(
                        output.status.success(),
                        "rosetta-cli did not finish successfully: {},/\
                    \n\n--------------------------\nstdout: {}, \
                    \n\n--------------------------\nstderr: {}",
                        output.status,
                        String::from_utf8(output.stdout).unwrap(),
                        String::from_utf8(output.stderr).unwrap()
                    );
                });
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn test_query_blocks_range() {
    let mut runner = TestRunner::new(TestRunnerConfig {
        max_shrink_iters: 0,
        cases: *NUM_TEST_CASES,
        ..Default::default()
    });

    runner
        .run(
            &(valid_transactions_strategy(
                (*MINTING_IDENTITY).clone(),
                DEFAULT_TRANSFER_FEE,
                50,
                SystemTime::now(),
            )
            .no_shrink()),
            |args_with_caller| {
                let rt = Runtime::new().unwrap();
                let setup = Setup::builder().build();

                rt.block_on(async {
                    let env = RosettaTestingEnvironmentBuilder::new(&setup)
                        .with_args_with_caller(args_with_caller.clone())
                        .build()
                        .await;
                    wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 0)
                        .await;

                    if !args_with_caller.is_empty() {
                        let rosetta_blocks = get_rosetta_blocks_from_icrc1_ledger(
                            env.icrc1_agent,
                            0,
                            *MAX_BLOCKS_PER_REQUEST,
                        )
                        .await;

                        let highest_block_index = rosetta_blocks.last().unwrap().index;
                        let num_blocks = rosetta_blocks.len();
                        let query_blocks_request = QueryBlockRangeRequest {
                            highest_block_index,
                            number_of_blocks: num_blocks as u64,
                        };
                        let query_block_range_response: QueryBlockRangeResponse = env
                            .rosetta_client
                            .call(
                                env.network_identifier.clone(),
                                "query_block_range".to_owned(),
                                query_blocks_request.try_into().unwrap(),
                            )
                            .await
                            .unwrap()
                            .result
                            .try_into()
                            .unwrap();
                        assert!(query_block_range_response.blocks.len() == num_blocks);
                        assert!(
                            query_block_range_response
                                .blocks
                                .iter()
                                .all(|block| block.block_identifier.index <= highest_block_index)
                        );
                    }
                });

                Ok(())
            },
        )
        .unwrap()
}

async fn get_block_operations(
    rosetta_client: &RosettaClient,
    network_identifier: NetworkIdentifier,
    block_index: u64,
) -> Vec<rosetta_core::objects::Operation> {
    let response = rosetta_client
        .block(
            network_identifier,
            PartialBlockIdentifier {
                index: Some(block_index),
                hash: None,
            },
        )
        .await
        .expect("Failed to fetch block");
    response
        .block
        .expect("Block response missing block")
        .transactions
        .first()
        .expect("Block has no transactions")
        .operations
        .clone()
}

#[test]
fn test_authorized_mint_and_burn_122() {
    let rt = Runtime::new().unwrap();
    let setup = Setup::builder()
        .with_custom_ledger_wasm(icrc3_test_ledger())
        .build();

    rt.block_on(async {
        let env = RosettaTestingEnvironmentBuilder::new(&setup).build().await;

        let agent = get_custom_agent(Arc::new(test_identity()), setup.port).await;

        let account_1 = Account {
            owner: PrincipalId::new_user_test_id(1).into(),
            subaccount: None,
        };
        let account_2 = Account {
            owner: PrincipalId::new_user_test_id(2).into(),
            subaccount: None,
        };
        let caller = PrincipalId::new_user_test_id(42);

        // Block 0: regular mint to account_1 (10M)
        let block0 = BlockBuilder::new(0, 0)
            .mint(account_1, Tokens::from(10_000_000_u64))
            .build();
        let idx = add_block(&agent, &env.icrc1_ledger_id, &block0)
            .await
            .expect("failed to add block 0");
        assert_eq!(idx, Nat::from(0_u64));

        // Block 1: minimal authorized mint to account_2 (5M) — no caller/mthd/reason
        let block1 = BlockBuilder::new(1, 1)
            .with_parent_hash(block0.hash().to_vec())
            .authorized_mint(account_2, Tokens::from(5_000_000_u64))
            .build();
        let idx = add_block(&agent, &env.icrc1_ledger_id, &block1)
            .await
            .expect("failed to add block 1");
        assert_eq!(idx, Nat::from(1_u64));

        // Block 2: full authorized mint to account_1 (2M) — with caller, mthd, reason, created_at_time
        let block2 = BlockBuilder::new(2, 2)
            .with_parent_hash(block1.hash().to_vec())
            .authorized_mint(account_1, Tokens::from(2_000_000_u64))
            .with_caller(caller.into())
            .with_mthd("152mint".to_string())
            .with_reason("funding".to_string())
            .with_created_at_time(1_700_000_000_000_000_000)
            .build();
        let idx = add_block(&agent, &env.icrc1_ledger_id, &block2)
            .await
            .expect("failed to add block 2");
        assert_eq!(idx, Nat::from(2_u64));

        // Block 3: minimal authorized burn from account_1 (1M)
        let block3 = BlockBuilder::new(3, 3)
            .with_parent_hash(block2.hash().to_vec())
            .authorized_burn(account_1, Tokens::from(1_000_000_u64))
            .build();
        let idx = add_block(&agent, &env.icrc1_ledger_id, &block3)
            .await
            .expect("failed to add block 3");
        assert_eq!(idx, Nat::from(3_u64));

        // Block 4: full authorized burn from account_1 (3M) — with caller, mthd, reason, created_at_time
        let block4 = BlockBuilder::new(4, 4)
            .with_parent_hash(block3.hash().to_vec())
            .authorized_burn(account_1, Tokens::from(3_000_000_u64))
            .with_caller(caller.into())
            .with_mthd("152burn".to_string())
            .with_reason("compliance".to_string())
            .with_created_at_time(1_700_000_001_000_000_000)
            .build();
        let idx = add_block(&agent, &env.icrc1_ledger_id, &block4)
            .await
            .expect("failed to add block 4");
        assert_eq!(idx, Nat::from(4_u64));

        // Wait for Rosetta to sync all blocks
        let synced = wait_for_rosetta_block(&env.rosetta_client, env.network_identifier.clone(), 4)
            .await
            .expect("Failed to sync Rosetta to block 4");
        assert_eq!(synced, 4);

        // Verify balances: account_1 = 10M + 2M - 1M - 3M = 8M, account_2 = 5M
        assert_rosetta_balance(
            account_1,
            4,
            8_000_000,
            &env.rosetta_client,
            env.network_identifier.clone(),
        )
        .await;
        assert_rosetta_balance(
            account_2,
            4,
            5_000_000,
            &env.rosetta_client,
            env.network_identifier.clone(),
        )
        .await;

        // Verify block 1 operations (minimal authorized mint)
        let ops1 =
            get_block_operations(&env.rosetta_client, env.network_identifier.clone(), 1).await;
        assert_eq!(ops1.len(), 1);
        assert_eq!(ops1[0].type_, OperationType::AuthorizedMint.to_string());
        assert_eq!(
            ops1[0].account.as_ref().unwrap(),
            &AccountIdentifier::from(account_2)
        );
        assert_eq!(ops1[0].amount.as_ref().unwrap().value, "5000000");
        // Minimal block: metadata should have no caller/mthd/reason
        if let Some(ref meta1) = ops1[0].metadata {
            assert!(meta1.get("caller").is_none() || meta1.get("caller").unwrap().is_null());
            assert!(meta1.get("mthd").is_none() || meta1.get("mthd").unwrap().is_null());
            assert!(meta1.get("reason").is_none() || meta1.get("reason").unwrap().is_null());
        }

        // Verify block 2 operations (full authorized mint with metadata)
        let ops2 =
            get_block_operations(&env.rosetta_client, env.network_identifier.clone(), 2).await;
        assert_eq!(ops2.len(), 1);
        assert_eq!(ops2[0].type_, OperationType::AuthorizedMint.to_string());
        assert_eq!(
            ops2[0].account.as_ref().unwrap(),
            &AccountIdentifier::from(account_1)
        );
        assert_eq!(ops2[0].amount.as_ref().unwrap().value, "2000000");
        let meta2 = ops2[0]
            .metadata
            .as_ref()
            .expect("Expected metadata on full authorized mint");
        assert_eq!(
            meta2.get("caller").and_then(|v| v.as_str()),
            Some(hex::encode(caller.as_slice()).as_str())
        );
        assert_eq!(meta2.get("mthd").and_then(|v| v.as_str()), Some("152mint"));
        assert_eq!(
            meta2.get("reason").and_then(|v| v.as_str()),
            Some("funding")
        );

        // Verify block 3 operations (minimal authorized burn)
        let ops3 =
            get_block_operations(&env.rosetta_client, env.network_identifier.clone(), 3).await;
        assert_eq!(ops3.len(), 1);
        assert_eq!(ops3[0].type_, OperationType::AuthorizedBurn.to_string());
        assert_eq!(
            ops3[0].account.as_ref().unwrap(),
            &AccountIdentifier::from(account_1)
        );
        assert_eq!(ops3[0].amount.as_ref().unwrap().value, "-1000000");
        // Minimal block: metadata should have no caller/mthd/reason
        if let Some(ref meta3) = ops3[0].metadata {
            assert!(meta3.get("caller").is_none() || meta3.get("caller").unwrap().is_null());
            assert!(meta3.get("mthd").is_none() || meta3.get("mthd").unwrap().is_null());
            assert!(meta3.get("reason").is_none() || meta3.get("reason").unwrap().is_null());
        }

        // Verify block 4 operations (full authorized burn with metadata)
        let ops4 =
            get_block_operations(&env.rosetta_client, env.network_identifier.clone(), 4).await;
        assert_eq!(ops4.len(), 1);
        assert_eq!(ops4[0].type_, OperationType::AuthorizedBurn.to_string());
        assert_eq!(
            ops4[0].account.as_ref().unwrap(),
            &AccountIdentifier::from(account_1)
        );
        assert_eq!(ops4[0].amount.as_ref().unwrap().value, "-3000000");
        let meta4 = ops4[0]
            .metadata
            .as_ref()
            .expect("Expected metadata on full authorized burn");
        assert_eq!(
            meta4.get("caller").and_then(|v| v.as_str()),
            Some(hex::encode(caller.as_slice()).as_str())
        );
        assert_eq!(meta4.get("mthd").and_then(|v| v.as_str()), Some("152burn"));
        assert_eq!(
            meta4.get("reason").and_then(|v| v.as_str()),
            Some("compliance")
        );

        // Verify search_transactions by account_1 (blocks 0, 2, 3, 4)
        let search_req_1 = SearchTransactionsRequest {
            network_identifier: env.network_identifier.clone(),
            account_identifier: Some(account_1.into()),
            ..Default::default()
        };
        let search_resp_1 = env
            .rosetta_client
            .search_transactions(&search_req_1)
            .await
            .expect("Failed to search transactions for account_1");
        let block_indices_1: HashSet<u64> = search_resp_1
            .transactions
            .iter()
            .map(|t| t.block_identifier.index)
            .collect();
        assert!(
            block_indices_1.contains(&0),
            "account_1 should appear in block 0"
        );
        assert!(
            block_indices_1.contains(&2),
            "account_1 should appear in block 2"
        );
        assert!(
            block_indices_1.contains(&3),
            "account_1 should appear in block 3"
        );
        assert!(
            block_indices_1.contains(&4),
            "account_1 should appear in block 4"
        );
        assert_eq!(
            block_indices_1.len(),
            4,
            "account_1 should appear in exactly 4 blocks"
        );

        // Verify search_transactions by account_2 (block 1)
        let search_req_2 = SearchTransactionsRequest {
            network_identifier: env.network_identifier.clone(),
            account_identifier: Some(account_2.into()),
            ..Default::default()
        };
        let search_resp_2 = env
            .rosetta_client
            .search_transactions(&search_req_2)
            .await
            .expect("Failed to search transactions for account_2");
        let block_indices_2: HashSet<u64> = search_resp_2
            .transactions
            .iter()
            .map(|t| t.block_identifier.index)
            .collect();
        assert!(
            block_indices_2.contains(&1),
            "account_2 should appear in block 1"
        );
        assert_eq!(
            block_indices_2.len(),
            1,
            "account_2 should appear in exactly 1 block"
        );
    });
}
