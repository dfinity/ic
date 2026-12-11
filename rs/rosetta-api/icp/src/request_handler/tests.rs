//! Tests for the RosettaRequestHandler.

use crate::{
    convert,
    errors::{ApiError, Details},
    ledger_client::LedgerAccess,
    models::{
        AccountBalanceRequest, BlockRequest, BlockTransactionRequest, CallRequest,
        ConstructionPayloadsRequest, ConstructionPayloadsRequestMetadata, NetworkRequest,
        ObjectMap, PartialBlockIdentifier, PublicKey, QueryBlockRangeRequest,
        QueryBlockRangeResponse, SearchTransactionsRequest,
    },
    request::Request,
    request_handler::{MAX_SEARCH_LIMIT, RosettaRequestHandler},
    request_types::{AddHotKey, Follow, PublicKeyOrPrincipal, Stake, StartDissolve},
};
use async_trait::async_trait;
use futures::{FutureExt, TryFutureExt, future::LocalBoxFuture};
use ic_ledger_canister_blocks_synchronizer::blocks::{
    Blocks, HashedBlock, RosettaBlocksMode, RosettaDbConfig,
};
use ic_ledger_canister_blocks_synchronizer_test_utils::sample_data::Scribe;
use ic_ledger_core::block::BlockType;
use ic_nns_governance_api::{KnownNeuron, ProposalInfo, manage_neuron::NeuronIdOrSubaccount};
use ic_types::{CanisterId, PrincipalId};
use icp_ledger::{
    AccountIdentifier, Block, DEFAULT_TRANSFER_FEE, Memo, Operation, TimeStamp, Tokens, TransferFee,
};
use rosetta_core::metrics::RosettaMetrics;
use std::{
    ops::Deref,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[allow(clippy::disallowed_types)]
use tokio::sync::RwLock;

/// A minimal mock ledger for testing the request handler.
/// Only implements enough to test `network_status` and the endpoints that read blocks.
#[allow(clippy::disallowed_types)]
struct MockLedger {
    blockchain: RwLock<Blocks>,
    canister_id: CanisterId,
    governance_canister_id: CanisterId,
}

#[allow(clippy::disallowed_types)]
impl MockLedger {
    fn new() -> Self {
        Self::new_with_blocks(Blocks::new_in_memory(RosettaDbConfig::default_disabled()).unwrap())
    }

    fn new_with_blocks(blockchain: Blocks) -> Self {
        Self {
            blockchain: RwLock::new(blockchain),
            canister_id: CanisterId::unchecked_from_principal(
                ic_types::PrincipalId::from_str("5v3p4-iyaaa-aaaaa-qaaaa-cai").unwrap(),
            ),
            governance_canister_id: ic_nns_constants::GOVERNANCE_CANISTER_ID,
        }
    }
}

#[async_trait]
impl LedgerAccess for MockLedger {
    async fn read_blocks<'a>(&'a self) -> Box<dyn Deref<Target = Blocks> + 'a> {
        Box::new(self.blockchain.read().await)
    }

    async fn sync_blocks(&self, _stopped: Arc<AtomicBool>) -> Result<(), ApiError> {
        Ok(())
    }

    fn ledger_canister_id(&self) -> &CanisterId {
        &self.canister_id
    }

    fn governance_canister_id(&self) -> &CanisterId {
        &self.governance_canister_id
    }

    async fn submit(
        &self,
        _signed_transaction: crate::models::SignedTransaction,
    ) -> Result<crate::request::transaction_results::TransactionResults, ApiError> {
        unimplemented!("Not needed for this test")
    }

    async fn cleanup(&self) {}

    fn token_symbol(&self) -> &str {
        "ICP"
    }

    async fn neuron_info(
        &self,
        _id: NeuronIdOrSubaccount,
        _verified: bool,
    ) -> Result<ic_nns_governance_api::NeuronInfo, ApiError> {
        unimplemented!("Not needed for this test")
    }

    async fn proposal_info(&self, _proposal_id: u64) -> Result<ProposalInfo, ApiError> {
        unimplemented!("Not needed for this test")
    }

    async fn pending_proposals(&self) -> Result<Vec<ProposalInfo>, ApiError> {
        unimplemented!("Not needed for this test")
    }

    async fn minimum_dissolve_delay(&self) -> Result<Option<u64>, ApiError> {
        unimplemented!("Not needed for this test")
    }

    async fn list_known_neurons(&self) -> Result<Vec<KnownNeuron>, ApiError> {
        unimplemented!("Not needed for this test")
    }

    async fn transfer_fee(&self) -> Result<TransferFee, ApiError> {
        unimplemented!("Not needed for this test")
    }

    // Like `LedgerClient`, read the mode under the blockchain lock.
    async fn rosetta_blocks_mode(&self) -> RosettaBlocksMode {
        self.blockchain.read().await.rosetta_blocks_mode
    }
}

/// Test that `network_status` returns an error when `initial_sync_complete` is false.
#[tokio::test]
async fn test_network_status_returns_error_during_initial_sync() {
    let ledger = Arc::new(MockLedger::new());
    let canister_id = ledger.ledger_canister_id();
    let canister_id_str = hex::encode(canister_id.get_ref().as_slice());

    let initial_sync_complete = Arc::new(AtomicBool::new(false));
    let req_handler = RosettaRequestHandler::new(
        crate::DEFAULT_BLOCKCHAIN.to_string(),
        ledger,
        RosettaMetrics::new(crate::DEFAULT_TOKEN_SYMBOL.to_string(), canister_id_str),
        Arc::clone(&initial_sync_complete),
    );

    let network_request = NetworkRequest {
        network_identifier: req_handler.network_id(),
        metadata: None,
    };

    // Verify that network_status returns an error when initial sync is incomplete
    let result = req_handler.network_status(network_request).await;
    assert!(
        result.is_err(),
        "Expected error when initial_sync_complete is false"
    );

    match result.unwrap_err() {
        ApiError::NotAvailableOffline(retriable, details) => {
            assert!(retriable, "Error should be retriable");
            assert_eq!(
                details,
                Details::from(
                    "The node is still syncing the blocks from the ledger canister. \
                     Please wait until the initial sync is complete."
                        .to_string()
                )
            );
        }
        other => panic!("Expected NotAvailableOffline error, got: {:?}", other),
    }
}

pub(super) mod construction {
    use crate::{
        ledger_client::LedgerClient,
        models::{
            Amount, ConstructionCombineRequest, ConstructionDeriveRequest,
            ConstructionPayloadsRequest, ConstructionPayloadsResponse, Currency, CurveType,
            NetworkIdentifier, Operation, OperationIdentifier, PublicKey, Signature, SignatureType,
            operation::OperationType,
        },
        request::Request,
        request_handler::RosettaRequestHandler,
        request_types::Disburse,
    };
    use ic_base_types::CanisterId;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use rosetta_core::{convert::principal_id_from_public_key, metrics::RosettaMetrics};
    use std::{
        str::FromStr,
        sync::{Arc, atomic::AtomicBool},
    };
    use url::Url;

    pub(crate) fn setup_handler() -> (
        RosettaRequestHandler,
        NetworkIdentifier,
        PublicKey,
        ic_ed25519::PrivateKey,
    ) {
        let key = ic_ed25519::PrivateKey::generate_using_rng(&mut UnwrapErr(SysRng));
        let ledger_client = futures::executor::block_on(LedgerClient::new(
            Url::from_str("http://localhost:1234").unwrap(),
            CanisterId::from_u64(1),
            "TKN".into(),
            CanisterId::from_u64(2),
            None,
            None,
            true,
            None,
            false,
            false, // optimize_search_indexes: disabled for tests
        ))
        .unwrap();
        let mock_canister_id_hex = "00000000000000000101";
        let initial_sync_complete = AtomicBool::new(true);
        let handler = RosettaRequestHandler::new(
            "Internet Computer".into(),
            ledger_client.into(),
            RosettaMetrics::new("TKN".into(), mock_canister_id_hex.into()),
            Arc::new(initial_sync_complete),
        );

        let network_identifier = handler.network_id();
        let pub_key = PublicKey {
            hex_bytes: hex::encode(key.public_key().serialize_raw()),
            curve_type: CurveType::Edwards25519,
        };

        (handler, network_identifier, pub_key, key)
    }

    pub(crate) fn setup_transfer_test() -> (
        RosettaRequestHandler,
        NetworkIdentifier,
        Vec<Operation>,
        PublicKey,
        ic_ed25519::PrivateKey,
    ) {
        let (handler, network_identifier, pub_key, key) = setup_handler();
        let currency = Currency {
            symbol: "TKN".into(),
            decimals: 8,
            metadata: None,
        };

        let account = handler
            .construction_derive(ConstructionDeriveRequest {
                network_identifier: network_identifier.clone(),
                public_key: pub_key.clone(),
                metadata: None,
            })
            .unwrap()
            .account_identifier;

        let operations = vec![
            Operation {
                operation_identifier: OperationIdentifier {
                    index: 0,
                    network_index: None,
                },
                related_operations: None,
                type_: OperationType::Transaction.to_string(),
                status: None,
                account: account.clone(),
                amount: Some(Amount {
                    value: "-100000000".into(),
                    currency: currency.clone(),
                    metadata: None,
                }),
                coin_change: None,
                metadata: None,
            },
            Operation {
                operation_identifier: OperationIdentifier {
                    index: 1,
                    network_index: None,
                },
                related_operations: None,
                type_: OperationType::Transaction.to_string(),
                status: None,
                account: account.clone(),
                amount: Some(Amount {
                    value: "100000000".into(),
                    currency: currency.clone(),
                    metadata: None,
                }),
                coin_change: None,
                metadata: None,
            },
            Operation {
                operation_identifier: OperationIdentifier {
                    index: 2,
                    network_index: None,
                },
                related_operations: None,
                type_: OperationType::Fee.to_string(),
                status: None,
                account,
                amount: Some(Amount {
                    value: "-1000000".into(),
                    currency,
                    metadata: None,
                }),
                coin_change: None,
                metadata: None,
            },
        ];

        (handler, network_identifier, operations, pub_key, key)
    }

    pub(crate) fn sign_and_combine(
        handler: &RosettaRequestHandler,
        network_identifier: &NetworkIdentifier,
        pub_key: &PublicKey,
        key: &ic_ed25519::PrivateKey,
        payloads: ConstructionPayloadsResponse,
    ) -> String {
        let signatures = payloads
            .payloads
            .into_iter()
            .map(|payload| {
                let bytes = hex::decode(payload.clone().hex_bytes).unwrap();
                Signature {
                    signing_payload: payload,
                    public_key: pub_key.clone(),
                    signature_type: SignatureType::Ed25519,
                    hex_bytes: hex::encode(key.sign_message(&bytes)),
                }
            })
            .collect();

        handler
            .construction_combine(ConstructionCombineRequest {
                network_identifier: network_identifier.clone(),
                unsigned_transaction: payloads.unsigned_transaction,
                signatures,
            })
            .unwrap()
            .signed_transaction
    }

    pub(crate) fn signed_disburse(
        handler: &RosettaRequestHandler,
        network_identifier: &NetworkIdentifier,
        pub_key: &PublicKey,
        key: &ic_ed25519::PrivateKey,
        neuron_index: u64,
    ) -> (Vec<Operation>, String, String) {
        let account =
            icp_ledger::AccountIdentifier::from(principal_id_from_public_key(pub_key).unwrap());
        let operations = Request::requests_to_operations(
            &[Request::Disburse(Disburse {
                account,
                amount: None,
                recipient: Some(icp_ledger::AccountIdentifier::from(
                    ic_types::PrincipalId::new_user_test_id(42),
                )),
                neuron_index,
            })],
            "TKN",
        )
        .unwrap();

        let payloads = handler
            .construction_payloads(ConstructionPayloadsRequest {
                network_identifier: network_identifier.clone(),
                operations: operations.clone(),
                metadata: None,
                public_keys: Some(vec![pub_key.clone()]),
            })
            .unwrap();
        let unsigned_transaction = payloads.unsigned_transaction.clone();
        let signed_transaction =
            sign_and_combine(handler, network_identifier, pub_key, key, payloads);

        (operations, unsigned_transaction, signed_transaction)
    }
}

/// Test that the endpoints that read blocks return the retriable error of `/network/status`
/// until the initial sync is complete, before they read the blocks: they answer even while the
/// blockchain is write-locked.
#[tokio::test]
async fn test_endpoints_that_read_blocks_return_error_during_initial_sync() {
    let ledger_blocks = make_ledger_blocks(&[1, 2]);
    let mut blockchain = Blocks::new_in_memory(RosettaDbConfig::default_disabled()).unwrap();
    sync(&mut blockchain, &ledger_blocks);
    let ledger = Arc::new(MockLedger::new_with_blocks(blockchain));
    let initial_sync_complete = Arc::new(AtomicBool::new(false));
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        ledger.clone(),
        Arc::clone(&initial_sync_complete),
    );
    let still_syncing = ApiError::NotAvailableOffline(
        true,
        Details::from(
            "The node is still syncing the blocks from the ledger canister. \
             Please wait until the initial sync is complete."
                .to_string(),
        ),
    );

    {
        let _writer = ledger.blockchain.write().await;
        for (endpoint, request) in requests_that_read_blocks(&req_handler, &ledger_blocks) {
            assert_eq!(
                request.now_or_never(),
                Some(Err(still_syncing.clone())),
                "{endpoint} during the initial sync"
            );
        }
    }

    initial_sync_complete.store(true, Ordering::Relaxed);
    for (endpoint, request) in requests_that_read_blocks(&req_handler, &ledger_blocks) {
        if let Err(err) = request.await {
            panic!("{endpoint} failed after the initial sync: {err:?}");
        }
    }
}

/// Test that during the initial sync, the request checks that come before the first block read
/// still return their own errors, and so do the `/call` methods that don't read blocks.
#[tokio::test]
async fn test_invalid_requests_get_their_own_errors_during_initial_sync() {
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(false)),
    );
    let network_identifier = req_handler.network_id();

    let mut account = convert::to_model_account_identifier(&AccountIdentifier::new(
        PrincipalId::new_anonymous(),
        None,
    ));
    account.address = "not an account".to_string();
    let result = req_handler
        .account_balance(
            AccountBalanceRequest::builder(network_identifier.clone(), account).build(),
        )
        .await;
    assert!(
        matches!(result, Err(ApiError::InvalidAccountId(false, _))),
        "{result:?}"
    );

    let result = req_handler
        .call(CallRequest::new(
            network_identifier.clone(),
            "query_block_range".to_string(),
            ObjectMap::new(),
        ))
        .await;
    assert!(
        matches!(result, Err(ApiError::InternalError(false, _))),
        "{result:?}"
    );

    let result = req_handler
        .call(CallRequest::new(
            network_identifier.clone(),
            "unsupported_method".to_string(),
            ObjectMap::new(),
        ))
        .await;
    assert!(
        matches!(result, Err(ApiError::InvalidRequest(false, _))),
        "{result:?}"
    );

    let mut search_transactions_request =
        SearchTransactionsRequest::builder(network_identifier).build();
    search_transactions_request.success = Some(true);
    let result = req_handler
        .search_transactions(search_transactions_request)
        .await;
    assert!(
        matches!(result, Err(ApiError::InvalidRequest(false, _))),
        "{result:?}"
    );
}

/// Returns a request to each endpoint that reads blocks, for a store with the given ledger
/// blocks, which mint to the anonymous principal.
fn requests_that_read_blocks<'a>(
    req_handler: &'a RosettaRequestHandler,
    ledger_blocks: &[HashedBlock],
) -> Vec<(&'static str, LocalBoxFuture<'a, Result<(), ApiError>>)> {
    let tip = ledger_blocks.last().unwrap();
    let network_identifier = req_handler.network_id();
    let account = convert::to_model_account_identifier(&AccountIdentifier::new(
        PrincipalId::new_anonymous(),
        None,
    ));
    let transaction_identifier = convert::hashed_block_to_rosetta_core_transaction(tip, "ICP")
        .unwrap()
        .transaction_identifier;
    vec![
        (
            "/account/balance",
            req_handler
                .account_balance(
                    AccountBalanceRequest::builder(network_identifier.clone(), account).build(),
                )
                .map_ok(|_| ())
                .boxed_local(),
        ),
        (
            "/block",
            block(req_handler, Some(tip.index), None)
                .map_ok(|_| ())
                .boxed_local(),
        ),
        (
            "/block/transaction",
            req_handler
                .block_transaction(BlockTransactionRequest::new(
                    network_identifier.clone(),
                    convert::block_id(tip).unwrap(),
                    transaction_identifier,
                ))
                .map_ok(|_| ())
                .boxed_local(),
        ),
        (
            "/call query_block_range",
            query_block_range(req_handler, tip.index, 1)
                .map_ok(|_| ())
                .boxed_local(),
        ),
        (
            "/network/status",
            req_handler
                .network_status(NetworkRequest {
                    network_identifier: network_identifier.clone(),
                    metadata: None,
                })
                .map_ok(|_| ())
                .boxed_local(),
        ),
        (
            "/search/transactions",
            req_handler
                .search_transactions(SearchTransactionsRequest::builder(network_identifier).build())
                .map_ok(|_| ())
                .boxed_local(),
        ),
    ]
}

/// Test that requests reading blocks don't deadlock with a writer of the blockchain, like the
/// sync thread. Tokio's `RwLock` is write-preferring, so a handler that read-locks the
/// blockchain while holding a read lock on it waits for a queued writer, which waits for the
/// handler.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_requests_do_not_deadlock_with_concurrent_writer() {
    assert_requests_do_not_deadlock_with_concurrent_writer(RosettaDbConfig::default_disabled())
        .await;
}

/// Like `test_requests_do_not_deadlock_with_concurrent_writer`, but with Rosetta blocks, which
/// `/block` returns for index 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_requests_do_not_deadlock_with_concurrent_writer_in_rosetta_blocks_mode() {
    assert_requests_do_not_deadlock_with_concurrent_writer(RosettaDbConfig::default_enabled())
        .await;
}

async fn assert_requests_do_not_deadlock_with_concurrent_writer(config: RosettaDbConfig) {
    let mut blockchain = Blocks::new_in_memory(config).unwrap();
    sync(
        &mut blockchain,
        &Vec::from(Scribe::new_with_sample_data(2, 0).blockchain),
    );
    let ledger = Arc::new(MockLedger::new_with_blocks(blockchain));
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        ledger.clone(),
        Arc::new(AtomicBool::new(true)),
    );

    let writer = tokio::spawn(async move {
        loop {
            drop(ledger.blockchain.write().await);
            tokio::task::yield_now().await;
        }
    });
    let block_request = BlockRequest {
        network_identifier: req_handler.network_id(),
        block_identifier: PartialBlockIdentifier {
            index: Some(1),
            hash: None,
        },
    };
    let query_block_range_request = CallRequest::new(
        req_handler.network_id(),
        "query_block_range".to_string(),
        ObjectMap::try_from(QueryBlockRangeRequest {
            highest_block_index: 1,
            number_of_blocks: 2,
        })
        .unwrap(),
    );
    let search_transactions_request =
        SearchTransactionsRequest::builder(req_handler.network_id()).build();
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(1) {
            req_handler.block(block_request.clone()).await.unwrap();
            req_handler
                .call(query_block_range_request.clone())
                .await
                .unwrap();
            req_handler
                .search_transactions(search_transactions_request.clone())
                .await
                .unwrap();
        }
    })
    .await;
    writer.abort();
    assert!(
        result.is_ok(),
        "request handler deadlocked with a concurrent writer"
    );
}

/// Returns ledger blocks with the given timestamps in seconds, each with a
/// different transaction, so that consecutive blocks with the same timestamp
/// end up in the same Rosetta block.
fn make_ledger_blocks(timestamps_secs: &[u64]) -> Vec<HashedBlock> {
    let mut blocks: Vec<HashedBlock> = vec![];
    for (index, timestamp_secs) in timestamps_secs.iter().enumerate() {
        let parent_hash = blocks.last().map(|hb| hb.hash);
        let timestamp = TimeStamp::from_nanos_since_unix_epoch(timestamp_secs * 1_000_000_000);
        let block = Block::new(
            parent_hash,
            Operation::Mint {
                to: AccountIdentifier::new(PrincipalId::new_anonymous(), None),
                amount: Tokens::from_e8s(index as u64 + 1),
            },
            Memo(index as u64),
            timestamp,
            timestamp,
            DEFAULT_TRANSFER_FEE,
        )
        .unwrap();
        blocks.push(HashedBlock::hash_block(
            block.encode(),
            parent_hash,
            index as u64,
            timestamp,
        ));
    }
    blocks
}

/// Stores `ledger_blocks`, verifies them and makes their Rosetta blocks, like
/// a sync does.
fn sync(blockchain: &mut Blocks, ledger_blocks: &[HashedBlock]) {
    for hb in ledger_blocks {
        blockchain.push(hb).unwrap();
    }
    let tip_index = ledger_blocks.last().unwrap().index;
    blockchain.set_hashed_block_to_verified(&tip_index).unwrap();
    blockchain
        .make_rosetta_blocks_if_enabled(tip_index)
        .unwrap();
}

fn handler(blockchain: Blocks) -> RosettaRequestHandler {
    RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new_with_blocks(blockchain)),
        Arc::new(AtomicBool::new(true)),
    )
}

async fn query_block_range(
    req_handler: &RosettaRequestHandler,
    highest_block_index: u64,
    number_of_blocks: u64,
) -> Result<QueryBlockRangeResponse, ApiError> {
    let response = req_handler
        .call(CallRequest::new(
            req_handler.network_id(),
            "query_block_range".to_string(),
            ObjectMap::try_from(QueryBlockRangeRequest {
                highest_block_index,
                number_of_blocks,
            })
            .unwrap(),
        ))
        .await?;
    Ok(QueryBlockRangeResponse::try_from(response.result).unwrap())
}

async fn block(
    req_handler: &RosettaRequestHandler,
    index: Option<u64>,
    hash: Option<String>,
) -> Result<rosetta_core::objects::Block, ApiError> {
    let response = req_handler
        .block(BlockRequest {
            network_identifier: req_handler.network_id(),
            block_identifier: PartialBlockIdentifier { index, hash },
        })
        .await?;
    Ok(response.block.unwrap())
}

/// Asserts that the endpoints that return ledger blocks give every ledger block
/// the previous ledger block as parent, by checking that they return the same
/// as with Rosetta blocks disabled.
async fn assert_ledger_blocks_have_ledger_parents(
    req_handler: &RosettaRequestHandler,
    ledger_blocks: &[HashedBlock],
) {
    let mut blockchain = Blocks::new_in_memory(RosettaDbConfig::default_disabled()).unwrap();
    sync(&mut blockchain, ledger_blocks);
    let without_rosetta_blocks = handler(blockchain);

    let num_blocks = ledger_blocks.len() as u64;
    let block_range = query_block_range(req_handler, num_blocks - 1, num_blocks)
        .await
        .unwrap();
    assert_eq!(
        block_range.blocks[0].parent_block_identifier,
        block_range.blocks[0].block_identifier
    );
    for pair in block_range.blocks.windows(2) {
        assert_eq!(pair[1].parent_block_identifier, pair[0].block_identifier);
    }
    for highest_block_index in 0..num_blocks {
        assert_eq!(
            query_block_range(req_handler, highest_block_index, num_blocks)
                .await
                .unwrap(),
            query_block_range(&without_rosetta_blocks, highest_block_index, num_blocks)
                .await
                .unwrap()
        );
    }

    let search_request = SearchTransactionsRequest::builder(req_handler.network_id()).build();
    assert_eq!(
        req_handler
            .search_transactions(search_request.clone())
            .await
            .unwrap(),
        without_rosetta_blocks
            .search_transactions(search_request)
            .await
            .unwrap()
    );

    for hb in ledger_blocks {
        let hash = convert::block_id(hb).unwrap().hash;
        assert_eq!(
            block(req_handler, None, Some(hash.clone())).await.unwrap(),
            block(&without_rosetta_blocks, None, Some(hash))
                .await
                .unwrap()
        );
    }
}

/// Test that in Rosetta blocks mode the endpoints that return ledger blocks give
/// them the previous ledger block as parent, instead of looking the parent up
/// among the Rosetta blocks.
#[tokio::test]
async fn test_ledger_blocks_have_ledger_parents_in_rosetta_blocks_mode() {
    let ledger_blocks = make_ledger_blocks(&[1, 1, 1, 2, 2, 2]);
    let mut blockchain = Blocks::new_in_memory(RosettaDbConfig::default_enabled()).unwrap();
    sync(&mut blockchain, &ledger_blocks);
    // Rosetta block 0 holds ledger blocks 0 to 2 and Rosetta block 1 holds
    // ledger blocks 3 to 5.
    assert_eq!(
        blockchain.rosetta_blocks_mode,
        RosettaBlocksMode::Enabled {
            first_rosetta_block_index: 0
        }
    );
    assert_eq!(
        blockchain.get_highest_rosetta_block_index().unwrap(),
        Some(1)
    );
    assert_eq!(
        Vec::from_iter(
            blockchain
                .get_rosetta_block(0)
                .unwrap()
                .transactions
                .into_keys()
        ),
        vec![0, 1, 2]
    );
    let req_handler = handler(blockchain);

    assert_ledger_blocks_have_ledger_parents(&req_handler, &ledger_blocks).await;

    let rosetta_block_0 = block(&req_handler, Some(0), None).await.unwrap();
    let rosetta_block_1 = block(&req_handler, Some(1), None).await.unwrap();
    assert_eq!(
        rosetta_block_0.parent_block_identifier,
        rosetta_block_0.block_identifier
    );
    assert_eq!(
        rosetta_block_1.parent_block_identifier,
        rosetta_block_0.block_identifier
    );
}

/// Like `test_ledger_blocks_have_ledger_parents_in_rosetta_blocks_mode`, but
/// with Rosetta blocks enabled on a store that already holds ledger blocks, so
/// that the first Rosetta block's parent is a ledger block.
#[tokio::test]
async fn test_ledger_blocks_have_ledger_parents_after_the_first_rosetta_block() {
    let ledger_blocks = make_ledger_blocks(&[1, 2, 3, 3, 4, 4]);
    let store_dir = tempfile::tempdir().unwrap();
    sync(
        &mut Blocks::new_persistent(store_dir.path(), RosettaDbConfig::default_disabled()).unwrap(),
        &ledger_blocks[..2],
    );
    let mut blockchain =
        Blocks::new_persistent(store_dir.path(), RosettaDbConfig::default_enabled()).unwrap();
    sync(&mut blockchain, &ledger_blocks[2..]);
    // Rosetta block 2 holds ledger blocks 2 and 3 and Rosetta block 3 holds
    // ledger blocks 4 and 5.
    assert_eq!(
        blockchain.rosetta_blocks_mode,
        RosettaBlocksMode::Enabled {
            first_rosetta_block_index: 2
        }
    );
    assert_eq!(
        blockchain.get_highest_rosetta_block_index().unwrap(),
        Some(3)
    );
    assert_eq!(
        Vec::from_iter(
            blockchain
                .get_rosetta_block(2)
                .unwrap()
                .transactions
                .into_keys()
        ),
        vec![2, 3]
    );
    let req_handler = handler(blockchain);

    assert_ledger_blocks_have_ledger_parents(&req_handler, &ledger_blocks).await;

    let rosetta_block_2 = block(&req_handler, Some(2), None).await.unwrap();
    let rosetta_block_3 = block(&req_handler, Some(3), None).await.unwrap();
    assert_eq!(
        rosetta_block_2.parent_block_identifier,
        convert::block_id(&ledger_blocks[1]).unwrap()
    );
    assert_eq!(
        rosetta_block_3.parent_block_identifier,
        rosetta_block_2.block_identifier
    );
}

/// Test that `/call query_block_range` returns only verified blocks, even if the
/// store holds unverified blocks past the verified tip.
#[tokio::test]
async fn test_query_block_range_returns_only_verified_blocks() {
    let ledger_blocks = make_ledger_blocks(&[1, 2, 3, 4]);
    let mut blockchain = Blocks::new_in_memory(RosettaDbConfig::default_disabled()).unwrap();
    sync(&mut blockchain, &ledger_blocks[..3]);
    blockchain.push(&ledger_blocks[3]).unwrap();
    assert!(!blockchain.is_verified_by_idx(&3).unwrap());
    let req_handler = handler(blockchain);

    let indices = |response: QueryBlockRangeResponse| {
        Vec::from_iter(
            response
                .blocks
                .iter()
                .map(|block| block.block_identifier.index),
        )
    };
    assert_eq!(
        indices(query_block_range(&req_handler, 3, 4).await.unwrap()),
        vec![0, 1, 2]
    );
    assert_eq!(
        indices(query_block_range(&req_handler, 3, 1).await.unwrap()),
        Vec::<u64>::new()
    );
    assert_eq!(
        indices(query_block_range(&req_handler, 2, 2).await.unwrap()),
        vec![1, 2]
    );
}

/// Test that `/search/transactions` finds the transactions of the oldest block
/// of a pruned store, whose parent the store no longer holds.
#[tokio::test]
async fn test_search_transactions_in_pruned_store() {
    let ledger_blocks = Vec::from(Scribe::new_with_sample_data(10, 0).blockchain);
    let mut blockchain = Blocks::new_in_memory(RosettaDbConfig::default_disabled()).unwrap();
    sync(&mut blockchain, &ledger_blocks);
    // Keeps block 0 and blocks 5 to 9.
    blockchain.prune(&ledger_blocks[5]).unwrap();
    let req_handler = handler(blockchain);

    let response = req_handler
        .search_transactions(SearchTransactionsRequest::builder(req_handler.network_id()).build())
        .await
        .unwrap();
    assert_eq!(
        Vec::from_iter(
            response
                .transactions
                .iter()
                .map(|tx| tx.block_identifier.index)
        ),
        vec![9, 8, 7, 6, 5, 0]
    );
    assert_eq!(response.next_offset, None);
}

/// Test that `search_transactions` caps a caller-supplied `limit` to `MAX_SEARCH_LIMIT`.
#[tokio::test]
async fn test_search_transactions_caps_limit() {
    // Fund the accounts generously so that fees do not drain them while generating transactions.
    let mut scribe = Scribe::new();
    scribe.gen_accounts(10, 1_000_000_000_000);
    for _ in 0..MAX_SEARCH_LIMIT {
        scribe.gen_transaction();
    }
    let num_blocks = scribe.blockchain.len() as u64;
    assert!(num_blocks > MAX_SEARCH_LIMIT as u64);
    let mut blockchain = Blocks::new_in_memory(RosettaDbConfig::default_disabled()).unwrap();
    blockchain
        .push_batch(scribe.blockchain.into_iter().collect(), None)
        .unwrap();
    blockchain
        .set_hashed_block_to_verified(&(num_blocks - 1))
        .unwrap();
    let req_handler = handler(blockchain);
    let request = |limit: i64, offset: Option<i64>| SearchTransactionsRequest {
        network_identifier: req_handler.network_id(),
        limit: Some(limit),
        offset,
        ..Default::default()
    };

    // A limit above the maximum is capped to the maximum
    let result = req_handler
        .search_transactions(request(i64::MAX, None))
        .await
        .unwrap();
    assert_eq!(result.transactions.len(), MAX_SEARCH_LIMIT);
    assert_eq!(result.total_count, MAX_SEARCH_LIMIT as i64);
    assert_eq!(result.next_offset, Some(MAX_SEARCH_LIMIT as i64));

    // The remaining transactions can be fetched using the returned offset
    let result = req_handler
        .search_transactions(request(i64::MAX, result.next_offset))
        .await
        .unwrap();
    assert_eq!(
        result.transactions.len() as u64,
        num_blocks - MAX_SEARCH_LIMIT as u64
    );
    assert_eq!(result.next_offset, None);

    // Paging with a max_block below the tip returns every matching transaction exactly once
    let max_block = MAX_SEARCH_LIMIT as u64 + 2;
    assert!(max_block < num_blocks - 1);
    let mut block_indices = vec![];
    let mut offset = None;
    for _ in 0..3 {
        let result = req_handler
            .search_transactions(SearchTransactionsRequest {
                max_block: Some(max_block as i64),
                ..request(i64::MAX, offset)
            })
            .await
            .unwrap();
        block_indices.extend(
            result
                .transactions
                .iter()
                .map(|tx| tx.block_identifier.index),
        );
        offset = result.next_offset;
        if offset.is_none() {
            break;
        }
    }
    assert_eq!(offset, None);
    assert_eq!(block_indices, (0..=max_block).rev().collect::<Vec<_>>());

    // A negative limit is still rejected
    assert!(
        req_handler
            .search_transactions(request(-1, None))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_search_transactions_excludes_unverified_blocks() {
    let mut scribe = Scribe::new();
    scribe.gen_accounts(2, 1_000_000);
    for _ in 0..10 {
        scribe.gen_transaction();
    }
    let num_blocks = scribe.blockchain.len() as u64;
    let verified_tip = num_blocks / 2;
    let mut blockchain = Blocks::new_in_memory(RosettaDbConfig::default_disabled()).unwrap();
    blockchain
        .push_batch(scribe.blockchain.into_iter().collect(), None)
        .unwrap();
    blockchain
        .set_hashed_block_to_verified(&verified_tip)
        .unwrap();
    let req_handler = handler(blockchain);

    // A max_block above the verified tip only returns verified blocks
    let result = req_handler
        .search_transactions(SearchTransactionsRequest {
            network_identifier: req_handler.network_id(),
            max_block: Some((num_blocks - 1) as i64),
            ..Default::default()
        })
        .await
        .unwrap();
    let block_indices: Vec<u64> = result
        .transactions
        .iter()
        .map(|tx| tx.block_identifier.index)
        .collect();
    assert_eq!(block_indices, (0..=verified_tip).rev().collect::<Vec<_>>());
    assert_eq!(result.next_offset, None);
}

const MAX_INGRESS_WINDOW_NANOS: u64 = 24 * 60 * 60 * 1_000_000_000;

fn construction_payloads_with_max_ingress_window(
    req_handler: &RosettaRequestHandler,
    requests: &[Request],
    public_key: PublicKey,
) -> Result<crate::models::ConstructionPayloadsResponse, ApiError> {
    let ingress_start = ic_types::time::current_time().as_nanos_since_unix_epoch();
    let metadata = ConstructionPayloadsRequestMetadata {
        memo: None,
        ingress_start: Some(ingress_start),
        ingress_end: Some(ingress_start + MAX_INGRESS_WINDOW_NANOS),
        created_at_time: None,
    };
    req_handler.construction_payloads(ConstructionPayloadsRequest {
        network_identifier: req_handler.network_id(),
        operations: Request::requests_to_operations(requests, "ICP").unwrap(),
        metadata: Some(metadata.try_into().unwrap()),
        public_keys: Some(vec![public_key]),
    })
}

fn stake_requests(account: AccountIdentifier, count: u64) -> Vec<Request> {
    (0..count)
        .map(|neuron_index| {
            Request::Stake(Stake {
                account,
                neuron_index,
            })
        })
        .collect()
}

fn assert_exceeds_max_signing_payloads(result: Result<impl std::fmt::Debug, ApiError>) {
    match result {
        Err(ApiError::InvalidRequest(false, details)) => assert!(
            format!("{details:?}").contains("must not exceed"),
            "unexpected error details: {details:?}"
        ),
        other => panic!("expected an invalid request error, got {other:?}"),
    }
}

/// A request with far more STAKE operations than the limit allows and the
/// maximum ingress window is rejected without building its signing payloads.
#[test]
fn should_reject_request_exceeding_max_signing_payloads() {
    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ed25519(1);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );

    let result = construction_payloads_with_max_ingress_window(
        &req_handler,
        &stake_requests(account, 30_000),
        public_key,
    );

    assert_exceeds_max_signing_payloads(result);
}

/// Just above the limit: 5 requests over the maximum ingress window are
/// rejected.
#[test]
fn should_reject_request_just_above_max_signing_payloads() {
    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ed25519(1);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );

    let result = construction_payloads_with_max_ingress_window(
        &req_handler,
        &stake_requests(account, 5),
        public_key,
    );

    assert_exceeds_max_signing_payloads(result);
}

/// A realistic neuron workflow of 4 requests, the most allowed over the
/// maximum ingress window.
fn neuron_workflow(account: AccountIdentifier, hot_key: PrincipalId) -> Vec<Request> {
    let neuron_index = 0;
    vec![
        Request::Transfer(Operation::Transfer {
            from: account,
            to: AccountIdentifier::from_hex(
                "42a3eb61d549dc9fe6429ce2361ec60a569b8befe43eb15a3fc5c88516711bc5",
            )
            .unwrap(),
            spender: None,
            amount: Tokens::from_e8s(100_000_000),
            fee: DEFAULT_TRANSFER_FEE,
        }),
        Request::Stake(Stake {
            account,
            neuron_index,
        }),
        Request::AddHotKey(AddHotKey {
            account,
            neuron_index,
            key: PublicKeyOrPrincipal::Principal(hot_key),
        }),
        Request::StartDissolve(StartDissolve {
            account,
            neuron_index,
        }),
    ]
}

/// A realistic neuron workflow with the maximum ingress window is accepted.
#[test]
fn should_accept_neuron_workflow_with_max_ingress_window() {
    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ed25519(1);
    let (_, _, _, hot_key) = ic_rosetta_test_utils::make_user_ed25519(2);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );
    let requests = neuron_workflow(account, hot_key);

    let response =
        construction_payloads_with_max_ingress_window(&req_handler, &requests, public_key)
            .expect("a realistic neuron workflow should be accepted");

    // One update and one read state payload per request and ingress expiry.
    assert_eq!(response.payloads.len(), requests.len() * 720 * 2);
}

fn follow_request(
    account: AccountIdentifier,
    controller: PrincipalId,
    followees: usize,
) -> Request {
    Request::Follow(Follow {
        account,
        topic: 0,
        followees: vec![u64::MAX; followees],
        controller: Some(controller),
        neuron_index: u64::MAX,
    })
}

fn assert_invalid_request_containing(
    result: Result<impl std::fmt::Debug, ApiError>,
    expected: &str,
) {
    match result {
        Err(ApiError::InvalidRequest(false, details)) => assert!(
            format!("{details:?}").contains(expected),
            "unexpected error details: {details:?}"
        ),
        other => panic!("expected an invalid request error, got {other:?}"),
    }
}

/// The largest requests Rosetta builds, governance `manage_neuron` calls such
/// as a FOLLOW with the maximum number of followees accepted by governance,
/// are accepted with the maximum ingress window.
#[test]
fn should_accept_largest_requests_with_max_ingress_window() {
    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ed25519(1);
    let (_, _, _, hot_key) = ic_rosetta_test_utils::make_user_ed25519(2);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );
    let requests = vec![
        follow_request(account, hot_key, 15),
        Request::AddHotKey(AddHotKey {
            account,
            neuron_index: u64::MAX,
            key: PublicKeyOrPrincipal::Principal(hot_key),
        }),
    ];

    construction_payloads_with_max_ingress_window(&req_handler, &requests, public_key)
        .expect("the largest legitimate requests should be accepted");
}

/// A request whose canister call argument exceeds the size limit is rejected
/// before its signing payloads are built.
#[test]
fn should_reject_request_with_oversized_arg() {
    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ed25519(1);
    let (_, _, _, hot_key) = ic_rosetta_test_utils::make_user_ed25519(2);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );

    let result = construction_payloads_with_max_ingress_window(
        &req_handler,
        &[follow_request(account, hot_key, 1_000)],
        public_key,
    );

    assert_invalid_request_containing(result, "must not be larger than");
}

fn construction_combine_with(
    req_handler: &RosettaRequestHandler,
    unsigned_transaction: crate::models::UnsignedTransaction,
    signatures: Vec<crate::models::Signature>,
) -> Result<crate::models::ConstructionCombineResponse, ApiError> {
    req_handler.construction_combine(crate::models::ConstructionCombineRequest {
        network_identifier: req_handler.network_id(),
        unsigned_transaction: unsigned_transaction.to_string(),
        signatures,
    })
}

/// `/construction/combine` applies the same limits as `/construction/payloads`
/// to a client-supplied unsigned transaction and its signatures before
/// building any envelopes.
#[test]
fn should_reject_combine_exceeding_limits() {
    use std::str::FromStr;

    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ed25519(1);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );
    let response = construction_payloads_with_max_ingress_window(
        &req_handler,
        &stake_requests(account, 1),
        public_key.clone(),
    )
    .unwrap();
    let unsigned_transaction =
        crate::models::UnsignedTransaction::from_str(&response.unsigned_transaction).unwrap();
    let ingress_expiry = unsigned_transaction.ingress_expiries[0];

    let mut too_many_pairs = unsigned_transaction.clone();
    too_many_pairs.ingress_expiries = (0..4 * 720 + 1).collect();
    assert_exceeds_max_signing_payloads(construction_combine_with(
        &req_handler,
        too_many_pairs,
        vec![],
    ));

    let mut oversized_arg = unsigned_transaction.clone();
    oversized_arg.updates[0].1.arg = ic_types::messages::Blob(vec![0; 4 * 1024 + 1]);
    assert_invalid_request_containing(
        construction_combine_with(&req_handler, oversized_arg, vec![]),
        "must not be larger than",
    );

    let mut oversized_nonce = unsigned_transaction.clone();
    oversized_nonce.updates[0].1.nonce = Some(ic_types::messages::Blob(vec![0; 4 * 1024 + 1]));
    assert_invalid_request_containing(
        construction_combine_with(&req_handler, oversized_nonce, vec![]),
        "must not be larger than",
    );

    let mut repeated_expiries = unsigned_transaction.clone();
    repeated_expiries.ingress_expiries = vec![ingress_expiry; 2];
    assert_invalid_request_containing(
        construction_combine_with(&req_handler, repeated_expiries, vec![]),
        "strictly increasing",
    );

    let mut repeated_updates = unsigned_transaction.clone();
    repeated_updates
        .updates
        .push(repeated_updates.updates[0].clone());
    assert_invalid_request_containing(
        construction_combine_with(&req_handler, repeated_updates, vec![]),
        "repeated canister updates",
    );

    // Combine overwrites the ingress expiry of each update, so updates that
    // differ only in their ingress expiry are repeated updates too.
    let mut updates_differing_in_expiry = unsigned_transaction.clone();
    let mut update = updates_differing_in_expiry.updates[0].clone();
    update.1.ingress_expiry = ingress_expiry;
    updates_differing_in_expiry.updates.push(update);
    assert_invalid_request_containing(
        construction_combine_with(&req_handler, updates_differing_in_expiry, vec![]),
        "repeated canister updates",
    );

    let mut decreasing_expiries = unsigned_transaction.clone();
    decreasing_expiries.ingress_expiries = vec![ingress_expiry, ingress_expiry - 1];
    assert_invalid_request_containing(
        construction_combine_with(&req_handler, decreasing_expiries, vec![]),
        "strictly increasing",
    );

    let signature = crate::models::Signature {
        signing_payload: response.payloads[0].clone(),
        public_key: public_key.clone(),
        signature_type: crate::models::SignatureType::Ed25519,
        hex_bytes: hex::encode([0_u8; 64]),
    };

    let mut oversized_signature = signature.clone();
    oversized_signature.hex_bytes = hex::encode([0_u8; 65]);
    assert_invalid_request_containing(
        construction_combine_with(
            &req_handler,
            unsigned_transaction.clone(),
            vec![oversized_signature],
        ),
        "signature must not be larger than",
    );

    let mut oversized_public_key = signature;
    oversized_public_key.public_key.hex_bytes = hex::encode([0_u8; 66]);
    assert_invalid_request_containing(
        construction_combine_with(
            &req_handler,
            unsigned_transaction,
            vec![oversized_public_key],
        ),
        "public key must not be larger than",
    );
}

/// A transaction with repeated requests is rejected, since the requests would
/// result in identical canister updates.
#[test]
fn should_reject_payloads_with_repeated_requests() {
    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ed25519(1);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );
    let stake = Request::Stake(Stake {
        account,
        neuron_index: 0,
    });

    let result = construction_payloads_with_max_ingress_window(
        &req_handler,
        &[stake.clone(), stake],
        public_key,
    );

    assert_invalid_request_containing(result, "repeated canister updates");
}

/// The combine request for a neuron workflow of 4 requests over the maximum
/// ingress window, i.e. at the pair limit, signed for every signing payload
/// with an uncompressed secp256k1 public key (the largest supported key
/// encoding), fits in the 4 MiB request body limit of the Rosetta server, and
/// is combined.
#[test]
fn should_combine_neuron_workflow_over_max_ingress_window() {
    const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

    let (account, _, public_key, _) = ic_rosetta_test_utils::make_user_ecdsa_secp256k1(1);
    assert_eq!(
        public_key.hex_bytes.len(),
        2 * 65,
        "expected an uncompressed key"
    );
    let (_, _, _, hot_key) = ic_rosetta_test_utils::make_user_ed25519(2);
    let req_handler = RosettaRequestHandler::new_with_default_blockchain(
        Arc::new(MockLedger::new()),
        Arc::new(AtomicBool::new(true)),
    );
    let response = construction_payloads_with_max_ingress_window(
        &req_handler,
        &neuron_workflow(account, hot_key),
        public_key.clone(),
    )
    .unwrap();
    let signatures: Vec<_> = response
        .payloads
        .iter()
        .map(|payload| crate::models::Signature {
            signing_payload: payload.clone(),
            public_key: public_key.clone(),
            signature_type: crate::models::SignatureType::Ecdsa,
            hex_bytes: hex::encode([0_u8; 64]),
        })
        .collect();
    let request = crate::models::ConstructionCombineRequest {
        network_identifier: req_handler.network_id(),
        unsigned_transaction: response.unsigned_transaction,
        signatures,
    };

    let request_len = serde_json::to_vec(&request).unwrap().len();
    assert!(
        request_len <= MAX_REQUEST_BODY_BYTES,
        "combine request of {request_len} bytes exceeds the request body limit"
    );
    req_handler
        .construction_combine(request)
        .expect("the largest transaction should be combined");
}

mod construction_endpoints {
    use super::construction::{
        setup_handler, setup_transfer_test, sign_and_combine, signed_disburse,
    };
    use crate::{
        errors::ApiError,
        models::{
            ConstructionHashRequest, ConstructionParseRequest, ConstructionPayloadsRequest,
            ConstructionPayloadsRequestMetadata, NetworkIdentifier, SignedTransaction,
            UnsignedTransaction,
        },
        request::Request,
        request_handler::RosettaRequestHandler,
        request_types::*,
        transaction_id::{NEURON_MANAGEMENT_PSEUDO_HASH, TransactionIdentifier},
    };
    use ic_ledger_canister_core::ledger::LedgerTransaction;
    use ic_types::PrincipalId;
    use icp_ledger::{AccountIdentifier, Memo, TimeStamp, Tokens, Transaction};
    use proptest::{prelude::*, strategy::Union};
    use rosetta_core::convert::principal_id_from_public_key;
    use std::{str::FromStr, time::SystemTime};

    type Tampering<'a> = Box<dyn Fn(&mut SignedTransaction) + 'a>;

    fn parse(
        handler: &RosettaRequestHandler,
        network_identifier: &NetworkIdentifier,
        signed: bool,
        transaction: String,
    ) -> Result<Vec<crate::models::Operation>, ApiError> {
        handler
            .construction_parse(ConstructionParseRequest {
                network_identifier: network_identifier.clone(),
                signed,
                transaction,
            })
            .map(|parsed| parsed.operations)
    }

    fn hash(
        handler: &RosettaRequestHandler,
        network_identifier: &NetworkIdentifier,
        transaction: &SignedTransaction,
    ) -> Result<String, ApiError> {
        handler
            .construction_hash(ConstructionHashRequest {
                network_identifier: network_identifier.clone(),
                signed_transaction: transaction.to_string(),
            })
            .map(|hash| hash.transaction_identifier.hash)
    }

    fn submitted(
        handler: &RosettaRequestHandler,
        transaction: &SignedTransaction,
    ) -> Result<Vec<Request>, ApiError> {
        transaction
            .requests
            .iter()
            .map(|request| {
                Request::from_signed_request(
                    request,
                    handler.ledger.ledger_canister_id(),
                    handler.ledger.governance_canister_id(),
                )
            })
            .collect()
    }

    fn arb_neuron_request(account: AccountIdentifier) -> impl Strategy<Value = Request> {
        let neuron_index = 0..4_u64;
        let other = PrincipalId::new_user_test_id(42);
        let controller = prop::option::of(Just(other));
        let recipient = prop::option::of(Just(AccountIdentifier::from(other)));
        let percentage = prop::option::of(1..=100_u32);
        Union::new(vec![
            neuron_index
                .clone()
                .prop_map(move |neuron_index| {
                    Request::Stake(Stake {
                        account,
                        neuron_index,
                    })
                })
                .boxed(),
            (neuron_index.clone(), controller.clone())
                .prop_map(move |(neuron_index, controller)| {
                    Request::NeuronInfo(NeuronInfo {
                        account,
                        controller,
                        neuron_index,
                    })
                })
                .boxed(),
            (0..4_u64)
                .prop_map(move |page_number| {
                    Request::ListNeurons(ListNeurons {
                        account,
                        page_number: Some(page_number),
                    })
                })
                .boxed(),
            (neuron_index.clone(), 0..u32::MAX as u64)
                .prop_map(move |(neuron_index, timestamp)| {
                    Request::SetDissolveTimestamp(SetDissolveTimestamp {
                        account,
                        neuron_index,
                        timestamp: crate::models::seconds::Seconds(timestamp),
                    })
                })
                .boxed(),
            (neuron_index.clone(), any::<bool>())
                .prop_map(move |(neuron_index, setting)| {
                    Request::ChangeAutoStakeMaturity(ChangeAutoStakeMaturity {
                        account,
                        neuron_index,
                        requested_setting_for_auto_stake_maturity: setting,
                    })
                })
                .boxed(),
            neuron_index
                .clone()
                .prop_map(move |neuron_index| {
                    Request::StartDissolve(StartDissolve {
                        account,
                        neuron_index,
                    })
                })
                .boxed(),
            neuron_index
                .clone()
                .prop_map(move |neuron_index| {
                    Request::StopDissolve(StopDissolve {
                        account,
                        neuron_index,
                    })
                })
                .boxed(),
            (
                neuron_index.clone(),
                prop::option::of((1..u64::MAX).prop_map(Tokens::from_e8s)),
                recipient.clone(),
            )
                .prop_map(move |(neuron_index, amount, recipient)| {
                    Request::Disburse(Disburse {
                        account,
                        amount,
                        recipient,
                        neuron_index,
                    })
                })
                .boxed(),
            (neuron_index.clone(), 1..=100_u32, recipient)
                .prop_map(move |(neuron_index, percentage_to_disburse, recipient)| {
                    Request::DisburseMaturity(DisburseMaturity {
                        account,
                        percentage_to_disburse,
                        recipient,
                        neuron_index,
                    })
                })
                .boxed(),
            neuron_index
                .clone()
                .prop_map(move |neuron_index| {
                    Request::AddHotKey(AddHotKey {
                        account,
                        neuron_index,
                        key: PublicKeyOrPrincipal::Principal(other),
                    })
                })
                .boxed(),
            neuron_index
                .clone()
                .prop_map(move |neuron_index| {
                    Request::RemoveHotKey(RemoveHotKey {
                        account,
                        neuron_index,
                        key: PublicKeyOrPrincipal::Principal(other),
                    })
                })
                .boxed(),
            (neuron_index.clone(), controller.clone(), percentage.clone())
                .prop_map(move |(neuron_index, controller, percentage_to_spawn)| {
                    Request::Spawn(Spawn {
                        account,
                        spawned_neuron_index: neuron_index + 10,
                        controller,
                        percentage_to_spawn,
                        neuron_index,
                    })
                })
                .boxed(),
            (neuron_index.clone(), percentage)
                .prop_map(move |(neuron_index, percentage_to_stake)| {
                    Request::StakeMaturity(StakeMaturity {
                        account,
                        percentage_to_stake,
                        neuron_index,
                    })
                })
                .boxed(),
            (
                neuron_index.clone(),
                prop::option::of(any::<u64>()),
                1..=2_i32,
            )
                .prop_map(move |(neuron_index, proposal, vote)| {
                    Request::RegisterVote(RegisterVote {
                        account,
                        proposal,
                        vote,
                        neuron_index,
                    })
                })
                .boxed(),
            (
                neuron_index.clone(),
                0..20_i32,
                prop::collection::vec(any::<u64>(), 0..15),
                controller.clone(),
            )
                .prop_map(move |(neuron_index, topic, followees, controller)| {
                    Request::Follow(Follow {
                        account,
                        topic,
                        followees,
                        controller,
                        neuron_index,
                    })
                })
                .boxed(),
            (neuron_index, controller)
                .prop_map(move |(neuron_index, controller)| {
                    Request::RefreshVotingPower(RefreshVotingPower {
                        account,
                        neuron_index,
                        controller,
                    })
                })
                .boxed(),
        ])
    }

    #[test]
    fn every_neuron_request_round_trips_through_the_construction_endpoints() {
        let (handler, network_identifier, pub_key, key) = setup_handler();
        let account = AccountIdentifier::from(principal_id_from_public_key(&pub_key).unwrap());
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let config = proptest::test_runner::Config {
            cases: 32,
            ..Default::default()
        };

        proptest!(config, |(
            requests in prop::collection::vec(arb_neuron_request(account), 1..=3)
                .prop_filter("payloads rejects repeated requests", |requests| {
                    requests.iter().enumerate().all(|(i, r)| !requests[..i].contains(r))
                }),
            ingress_window_secs in prop::option::of(600..1_800_u64),
        )| {
            let operations = Request::requests_to_operations(&requests, "TKN").unwrap();
            let metadata = ingress_window_secs.map(|secs| {
                ConstructionPayloadsRequestMetadata {
                    memo: None,
                    created_at_time: Some(now),
                    ingress_start: Some(now),
                    ingress_end: Some(now + secs * 1_000_000_000),
                }
                .try_into()
                .unwrap()
            });
            let payloads = handler
                .construction_payloads(ConstructionPayloadsRequest {
                    network_identifier: network_identifier.clone(),
                    operations: operations.clone(),
                    metadata,
                    public_keys: Some(vec![pub_key.clone()]),
                })
                .unwrap();

            prop_assert_eq!(
                &parse(&handler, &network_identifier, false, payloads.unsigned_transaction.clone()).unwrap(),
                &operations
            );

            let signed = sign_and_combine(&handler, &network_identifier, &pub_key, &key, payloads);
            prop_assert_eq!(
                &parse(&handler, &network_identifier, true, signed.clone()).unwrap(),
                &operations
            );

            let signed = SignedTransaction::from_str(&signed).unwrap();
            prop_assert_eq!(submitted(&handler, &signed).unwrap(), requests);
            prop_assert_eq!(
                hash(&handler, &network_identifier, &signed).unwrap(),
                NEURON_MANAGEMENT_PSEUDO_HASH
            );
        });
    }

    #[test]
    fn the_construction_endpoints_reject_a_request_that_differs_from_its_signed_payload() {
        let (handler, network_identifier, operations, pub_key, key) = setup_transfer_test();
        let signer = AccountIdentifier::from(principal_id_from_public_key(&pub_key).unwrap());
        let memo = 5;
        let created_at_time = 1_700_000_000_000_000_000;
        let transfer_payloads = handler
            .construction_payloads(ConstructionPayloadsRequest {
                network_identifier: network_identifier.clone(),
                operations,
                metadata: Some(
                    ConstructionPayloadsRequestMetadata {
                        memo: Some(memo),
                        created_at_time: Some(created_at_time),
                        ingress_start: None,
                        ingress_end: None,
                    }
                    .try_into()
                    .unwrap(),
                ),
                public_keys: Some(vec![pub_key.clone()]),
            })
            .unwrap();
        let transfer = SignedTransaction::from_str(&sign_and_combine(
            &handler,
            &network_identifier,
            &pub_key,
            &key,
            transfer_payloads,
        ))
        .unwrap();
        let (_, unsigned_disburse, disburse) =
            signed_disburse(&handler, &network_identifier, &pub_key, &key, 7);
        let (_, _, other_disburse) =
            signed_disburse(&handler, &network_identifier, &pub_key, &key, 9);
        let disburse = SignedTransaction::from_str(&disburse).unwrap();
        let other_envelope = SignedTransaction::from_str(&other_disburse)
            .unwrap()
            .requests[0]
            .1[0]
            .clone();

        let honest = SignedTransaction {
            requests: vec![transfer.requests[0].clone(), disburse.requests[0].clone()],
        };
        let expected_hash = TransactionIdentifier::from(
            &Transaction::new(
                signer,
                signer,
                None,
                Tokens::from_e8s(100_000_000),
                Tokens::from_e8s(1_000_000),
                Memo(memo),
                TimeStamp::from_nanos_since_unix_epoch(created_at_time),
            )
            .hash(),
        );
        assert_eq!(
            hash(&handler, &network_identifier, &honest).unwrap(),
            expected_hash.0.hash
        );
        parse(&handler, &network_identifier, true, honest.to_string()).unwrap();
        submitted(&handler, &honest).unwrap();

        let tamperings: Vec<(&str, Tampering, &str)> = vec![
            (
                "rewritten neuron index",
                Box::new(|t| t.requests[1].0 = RequestType::Disburse { neuron_index: 0 }),
                "does not belong to the neuron Rosetta would display",
            ),
            (
                "substituted command",
                Box::new(|t| t.requests[1].0 = RequestType::StartDissolve { neuron_index: 7 }),
                "The signed manage_neuron command is not the",
            ),
            (
                "relabelled transfer",
                Box::new(|t| t.requests[0].0 = RequestType::StartDissolve { neuron_index: 0 }),
                "A neuron request must be addressed to canister",
            ),
            (
                "envelope of another request",
                Box::new(|t| t.requests[1].1.push(other_envelope.clone())),
                "must differ only in their ingress expiry",
            ),
            (
                "read state of another request",
                Box::new(|t| t.requests[1].1[0].read_state = other_envelope.read_state.clone()),
                "must read the result of that",
            ),
            (
                "no envelope",
                Box::new(|t| t.requests[1].1.clear()),
                "No request payload provided",
            ),
        ];

        for (name, tamper, expected) in tamperings {
            let mut tampered = honest.clone();
            tamper(&mut tampered);
            let results = [
                (
                    "parse",
                    parse(&handler, &network_identifier, true, tampered.to_string()).map(|_| ()),
                ),
                (
                    "hash",
                    hash(&handler, &network_identifier, &tampered).map(|_| ()),
                ),
                ("submit", submitted(&handler, &tampered).map(|_| ())),
            ];
            for (endpoint, result) in results {
                let err = result.expect_err(&format!("{endpoint} accepted {name}"));
                assert!(
                    format!("{err:?}").contains(expected),
                    "{endpoint} rejected {name} with {err:?}, expected {expected:?}"
                );
            }
        }

        let mut unsigned = UnsignedTransaction::from_str(&unsigned_disburse).unwrap();
        unsigned.updates[0].0 = RequestType::Disburse { neuron_index: 0 };
        let err = parse(&handler, &network_identifier, false, unsigned.to_string()).unwrap_err();
        assert!(
            format!("{err:?}").contains("does not belong to the neuron Rosetta would display"),
            "{err:?}"
        );
    }
}

#[tokio::test]
async fn construction_submit_refuses_a_read_state_call_the_ic_would_reject() {
    use crate::models::{
        ConstructionPayloadsRequest, ConstructionSubmitRequest, SignedTransaction,
    };
    use ic_types::messages::Blob;

    let (handler, network_identifier, operations, pub_key, key) =
        construction::setup_transfer_test();
    let payloads = handler
        .construction_payloads(ConstructionPayloadsRequest {
            network_identifier: network_identifier.clone(),
            operations,
            metadata: None,
            public_keys: Some(vec![pub_key.clone()]),
        })
        .unwrap();
    let signed_transaction =
        construction::sign_and_combine(&handler, &network_identifier, &pub_key, &key, payloads);
    let submit = |signed_transaction| {
        handler.construction_submit(ConstructionSubmitRequest {
            network_identifier: network_identifier.clone(),
            signed_transaction,
        })
    };

    let err = submit(signed_transaction.clone()).await.unwrap_err();
    assert!(
        matches!(err, ApiError::NotAvailableOffline(..)),
        "expected the offline ledger to be reached, got {err:?}"
    );

    let mut corrupted = SignedTransaction::from_str(&signed_transaction).unwrap();
    for (_, envelopes) in &mut corrupted.requests {
        for envelope in envelopes {
            envelope.read_state.sender_sig = Some(Blob(vec![0; 64]));
        }
    }
    let err = submit(corrupted.to_string()).await.unwrap_err();
    assert!(
        format!("{err:?}").contains("whose read-state call the IC would reject"),
        "unexpected error: {err:?}"
    );
}
