#![allow(clippy::disallowed_types)]
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use core::ops::Deref;
use std::time::Instant;

use ic_ledger_core::block::{BlockIndex, BlockType, EncodedBlock};
use ic_ledger_hash_of::HashOf;
use icp_ledger::{Block, TipOfChainRes};
use tokio::sync::{Mutex, RwLock, RwLockWriteGuard};
use tokio::time::Duration;
use tracing::{debug, error, info, trace};

use crate::blocks::BlockStoreError;
use crate::blocks::{Blocks, HashedBlock, RosettaDbConfig};
use crate::blocks_access::BlocksAccess;
use crate::certification::{VerificationInfo, verify_block_hash};
use crate::errors::Error;
use rosetta_core::metrics::RosettaMetrics;

// If pruning is enabled, instead of pruning after each new block
// we'll wait for PRUNE_DELAY blocks to accumulate and prune them in one go
const PRUNE_DELAY: u64 = 100000;

const PRINT_SYNC_PROGRESS_THRESHOLD: u64 = 1000;

use indicatif::{ProgressBar, ProgressStyle};

const DATABASE_WRITE_BLOCKS_BATCH_SIZE: u64 = 500000;
// Max number of retry in case of query failure while retrieving blocks.
const MAX_RETRY: u8 = 5;

const MAX_RETRIES_QUERY_TIP_BLOCK: u8 = 5;
const RETRY_DELAY_QUERY_TIP_BLOCK: Duration = Duration::from_millis(500);

struct BlockWithIndex {
    block: Block,
    index: BlockIndex,
}

/// Downloads the blocks of the Ledger to either an in-memory store or to
/// a local sqlite store
pub struct LedgerBlocksSynchronizer<B>
where
    B: BlocksAccess,
{
    pub blockchain: RwLock<Blocks>,
    /// Serializes `sync_blocks` calls, which lock `blockchain` only while
    /// they access the store.
    sync_lock: Mutex<()>,
    blocks_access: Option<Arc<B>>,
    store_max_blocks: Option<u64>,
    verification_info: Option<VerificationInfo>,
    rosetta_metrics: RosettaMetrics,
    /// How many blocks a sync fetches before it stores them. Tests lower it.
    database_write_blocks_batch_size: u64,
}

impl<B: BlocksAccess> LedgerBlocksSynchronizer<B> {
    pub async fn new(
        blocks_access: Option<Arc<B>>,
        store_location: Option<&std::path::Path>,
        store_max_blocks: Option<u64>,
        verification_info: Option<VerificationInfo>,
        config: RosettaDbConfig,
    ) -> Result<LedgerBlocksSynchronizer<B>, Error> {
        let rosetta_metrics =
            RosettaMetrics::new("ICP".to_string(), "ryjl3-tyaaa-aaaaa-aaaba-cai".to_string());
        let mut blocks = match store_location {
            Some(loc) => Blocks::new_persistent(loc, config)?,
            None => Blocks::new_in_memory(config)?,
        };

        if let Some(blocks_access) = &blocks_access {
            Self::verify_store(&blocks, blocks_access).await?;
            if let Some(verification_info) = &verification_info {
                // verify if we have the right certificate/we are connecting to the right
                // canister
                Self::verify_tip_of_chain(blocks_access, verification_info).await?;
            }
        }

        info!("Loading blocks from store");
        let first_block = blocks.get_first_hashed_block();
        let last_block = blocks.get_latest_hashed_block();
        if let (Ok(first), Ok(last)) = (&first_block, &last_block) {
            info!(
                "Ledger client is up. Loaded {} blocks from store. First block at {}, last at {}",
                (last.index - first.index).to_string(),
                first.index.to_string(),
                last.index.to_string()
            );
        } else {
            info!(
                "Ledger client is up. Loaded {} blocks from store. First block at {}, last at {}",
                0, "None", "None"
            );
        }

        if let Ok(x) = last_block {
            rosetta_metrics.set_synced_height(x.index);
        }
        if let Ok(x) = blocks.get_latest_verified_hashed_block() {
            rosetta_metrics.set_verified_height(x.index);
        }

        blocks.try_prune(&store_max_blocks, PRUNE_DELAY)?;

        Ok(Self {
            blockchain: RwLock::new(blocks),
            sync_lock: Mutex::new(()),
            blocks_access,
            store_max_blocks,
            verification_info,
            rosetta_metrics,
            database_write_blocks_batch_size: DATABASE_WRITE_BLOCKS_BATCH_SIZE,
        })
    }

    async fn verify_store(blocks: &Blocks, canister_access: &B) -> Result<(), Error> {
        debug!("Verifying store...");
        let first_block = blocks.get_first_hashed_block().ok();
        match blocks.get_hashed_block(&0) {
            Ok(store_genesis) => {
                let genesis = canister_access
                    .query_raw_block(0)
                    .await
                    .map_err(Error::InternalError)?
                    .expect("Blockchain in the ledger canister is empty");

                if store_genesis.hash != Block::block_hash(&genesis) {
                    let msg = format!(
                        "Genesis block from the store is different than \
                        in the ledger canister. Store hash: {}, canister hash: {}",
                        store_genesis.hash,
                        Block::block_hash(&genesis)
                    );
                    error!("{}", msg);
                    return Err(Error::InternalError(msg));
                }
            }
            Err(BlockStoreError::NotFound(0)) => {
                if first_block.is_some() {
                    let msg = "Snapshot found, but genesis block not present in the store";
                    error!("{}", msg);
                    return Err(Error::InternalError(msg.to_string()));
                }
            }
            Err(e) => {
                let msg = format!("Error loading genesis block: {e:?}");
                error!("{}", msg);
                return Err(Error::InternalError(msg));
            }
        }

        // https://github.com/rust-lang/rust-clippy/issues/4530
        #[allow(clippy::unnecessary_unwrap)]
        if first_block.is_some() && first_block.as_ref().unwrap().index > 0 {
            let first_block = first_block.unwrap();
            let queried_block = canister_access
                .query_raw_block(first_block.index)
                .await
                .map_err(Error::InternalError)?;
            if queried_block.is_none() {
                let msg = format!(
                    "Oldest block snapshot does not match the block on \
                    the blockchain. Block with this index not found: {}",
                    first_block.index
                );
                error!("{}", msg);
                return Err(Error::InternalError(msg));
            }
            let queried_block = queried_block.unwrap();
            if first_block.hash != Block::block_hash(&queried_block) {
                let msg = format!(
                    "Oldest block snapshot does not match the block on \
                    the blockchain. Index: {}, snapshot hash: {}, canister hash: {}",
                    first_block.index,
                    first_block.hash,
                    Block::block_hash(&queried_block)
                );
                error!("{}", msg);
                return Err(Error::InternalError(msg));
            }
        }

        debug!("Verifying store done");
        Ok(())
    }

    async fn verify_tip_of_chain(
        canister_access: &B,
        verification_info: &VerificationInfo,
    ) -> Result<(), Error> {
        let TipOfChainRes {
            tip_index,
            certification,
        } = canister_access
            .query_tip()
            .await
            .map_err(Error::InternalError)?;
        let tip_block = canister_access
            .query_raw_block(tip_index)
            .await
            .map_err(Error::InternalError)?
            .expect("Blockchain in the ledger canister is empty");
        verify_block_hash(
            &certification,
            Block::block_hash(&tip_block),
            verification_info,
        )
        .map_err(Error::InternalError)?;
        Ok(())
    }

    pub async fn read_blocks(&self) -> Box<dyn Deref<Target = Blocks> + '_> {
        Box::new(self.blockchain.read().await)
    }

    /// Return the tip of the chain with its index or error if the tip cannot be verified
    ///
    /// Note that self.verification_info must be set in order to verify the tip. If it's
    /// not set then this method will return the tip without verifying it.
    async fn query_verified_tip(&self) -> Result<BlockWithIndex, String> {
        let canister = self.blocks_access.as_ref().unwrap();
        let TipOfChainRes {
            tip_index,
            certification,
        } = canister.query_tip().await?;
        // Gets tip block with retries
        let mut retry = 0;
        let encoded_block = loop {
            let tip_block = canister.query_raw_block(tip_index).await?;
            if let Some(tip_block) = tip_block {
                break Ok(tip_block);
            }
            if retry == MAX_RETRIES_QUERY_TIP_BLOCK {
                break Err(format!(
                    "Failed to retrieve tip block after {MAX_RETRIES_QUERY_TIP_BLOCK} retries"
                ));
            }
            retry += 1;
            tokio::time::sleep(RETRY_DELAY_QUERY_TIP_BLOCK).await;
        }?;

        let block = Block::decode(encoded_block.clone())?;
        if let Some(info) = &self.verification_info {
            let hash = HashedBlock::hash_block(
                encoded_block,
                block.parent_hash,
                tip_index,
                block.timestamp,
            )
            .hash;
            verify_block_hash(&certification, hash, info)?;
        }
        Ok(BlockWithIndex {
            block,
            index: tip_index,
        })
    }

    pub async fn sync_blocks(
        &self,
        stopped: Arc<AtomicBool>,
        up_to_block_included: Option<BlockIndex>,
    ) -> Result<(), Error> {
        let _sync_guard = self.sync_lock.lock().await;
        let tip = self
            .query_verified_tip()
            .await
            .map_err(Error::InternalError)?;
        if tip.index == u64::MAX {
            error!("Bogus value of tip index: {}", tip.index);
            return Err(Error::InternalError(
                "Received tip_index == u64::MAX".to_string(),
            ));
        }
        self.rosetta_metrics.set_target_height(tip.index);

        let latest_hb_opt = self.blockchain.read().await.get_latest_hashed_block();
        let (last_block_hash, next_block_index) = match latest_hb_opt {
            Ok(hb) => (Some(hb.hash), hb.index + 1),
            Err(_) => (None, 0),
        };

        if next_block_index == tip.index + 1 {
            return Ok(());
        }
        if next_block_index > tip.index + 1 {
            trace!(
                "Tip received from the Ledger is lower than what we already have (queried lagging replica?),
                Ledger tip index: {}, local copy tip index+1: {}",
                tip.index,
                next_block_index
            );
            return Ok(());
        }

        let up_to_block_included = tip.index.min(up_to_block_included.unwrap_or(u64::MAX - 1));

        if next_block_index > up_to_block_included {
            return Ok(()); // nothing to do nor report, local copy has enough blocks
        }

        trace!(
            "Sync {} blocks from index: {}, ledger tip index: {}",
            up_to_block_included + 1 - next_block_index,
            next_block_index,
            tip.index
        );

        let tip_index = tip.index;

        let mut blockchain = self
            .sync_range_of_blocks(
                Range {
                    start: next_block_index,
                    end: up_to_block_included + 1,
                },
                last_block_hash,
                stopped,
                tip,
            )
            .await?;

        blockchain.make_rosetta_blocks_if_enabled(tip_index)?;

        info!(
            "You are all caught up to block {}",
            blockchain.get_latest_hashed_block()?.index
        );

        blockchain
            .try_prune(&self.store_max_blocks, PRUNE_DELAY)
            .map_err(|_| Error::InternalError("Failed to prune store".to_string()))
    }

    /// Fetches the blocks in `range` from the ledger and stores them.
    ///
    /// Locks the blockchain only to store blocks, not while fetching them,
    /// and returns the write guard under which the last blocks were stored
    /// and verified.
    async fn sync_range_of_blocks(
        &self,
        range: Range<BlockIndex>,
        first_block_parent_hash: Option<HashOf<EncodedBlock>>,
        stopped: Arc<AtomicBool>,
        tip: BlockWithIndex,
    ) -> Result<RwLockWriteGuard<'_, Blocks>, Error> {
        let t_total = Instant::now();
        if range.is_empty() {
            return Ok(self.blockchain.write().await);
        }
        let progress_bar = if range.end - range.start >= PRINT_SYNC_PROGRESS_THRESHOLD {
            info!(
                "Syncing {} blocks. New tip will be {}",
                range.end - range.start,
                range.end - 1,
            );
            let bar = ProgressBar::new(range.end - range.start);
            bar.set_style(
                ProgressStyle::with_template(
                    "[{elapsed_precise}] [{bar:100}] {pos:>7}/{len:7} {msg}",
                )
                .unwrap()
                .progress_chars("=> "),
            );
            Some(bar)
        } else {
            None
        };

        let canister = self.blocks_access.as_ref().unwrap();
        let mut i = range.start;
        let mut last_block_hash = first_block_parent_hash;
        let mut block_batch: Vec<HashedBlock> = Vec::new();
        while i < range.end {
            if stopped.load(Relaxed) {
                return Err(Error::InternalError("Interrupted".to_string()));
            }

            debug!("Asking for blocks [{},{})", i, range.end);
            let mut retry = 0;
            if let Some(bar) = &progress_bar {
                bar.set_message("query blocks");
            }
            let batch = loop {
                let batch = canister
                    .clone()
                    .multi_query_blocks(Range {
                        start: i,
                        end: range.end,
                    })
                    .await
                    .map_err(Error::InternalError);
                if let Some(bar) = &progress_bar {
                    bar.tick();
                }
                if batch.is_ok() || retry == MAX_RETRY {
                    if let Ok(encoded_blocks) = &batch {
                        self.rosetta_metrics
                            .add_blocks_fetched(encoded_blocks.len() as u64);
                    }
                    break batch;
                }
                self.rosetta_metrics.inc_fetch_retries();
                retry += 1;
            }
            .map_err(|e| {
                error!(
                    "Failed to fetch blocks [{},{}] after {} attempts: {:?}",
                    i, range.end, MAX_RETRY, e
                );
                e
            })?;

            debug!("Got batch of len: {}", batch.len());
            if batch.is_empty() {
                return Err(Error::InternalError(format!(
                    "Couldn't fetch blocks [{},{}) (batch result empty)",
                    i, range.end
                )));
            }
            // Blocks past `range.end` would be stored without being checked
            // against the certified tip.
            if batch.len() as u64 > range.end - i {
                return Err(Error::InternalError(format!(
                    "Got {} blocks when asking for blocks [{},{})",
                    batch.len(),
                    i,
                    range.end
                )));
            }
            if let Some(bar) = &progress_bar {
                bar.set_message("decode blocks");
            };
            for raw_block in batch {
                let block = Block::decode(raw_block.clone())
                    .map_err(|err| Error::InternalError(format!("Cannot decode block: {err}")))?;
                if block.parent_hash != last_block_hash {
                    let err_msg = format!(
                        "Block at {}: parent hash mismatch. Expected: {:?}, got: {:?}",
                        i, last_block_hash, block.parent_hash
                    );
                    error!("{}", err_msg);
                    return Err(Error::InternalError(err_msg));
                }
                if i == tip.index && block != tip.block {
                    return Err(Error::invalid_tip_of_chain(tip.index, tip.block, block));
                }
                let hb = HashedBlock::hash_block(raw_block, last_block_hash, i, block.timestamp);
                last_block_hash = Some(hb.hash);
                block_batch.push(hb);
                if let Some(bar) = &progress_bar {
                    bar.inc(1);
                }
                i += 1;
            }
            self.rosetta_metrics.set_synced_height(i - 1);
            // The last blocks are stored below, under the same write lock as
            // their verification.
            if i < range.end
                && (i - range.start).is_multiple_of(self.database_write_blocks_batch_size)
            {
                if let Some(bar) = &progress_bar {
                    bar.set_message("store blocks");
                    bar.set_position(bar.position() - block_batch.len() as u64)
                };
                self.blockchain
                    .write()
                    .await
                    .push_batch(block_batch, progress_bar.as_ref())?;
                block_batch = Vec::new();
            }
        }
        let mut blockchain = self.blockchain.write().await;
        blockchain.push_batch(block_batch, progress_bar.as_ref())?;
        if let Some(bar) = &progress_bar {
            bar.finish();
        }
        info!("Synced took {} seconds", t_total.elapsed().as_secs_f64());
        blockchain.set_hashed_block_to_verified(&(range.end - 1))?;
        self.rosetta_metrics.set_verified_height(range.end - 1);
        Ok(blockchain)
    }
}

#[cfg(test)]
mod test {

    use std::ops::Range;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::time::Duration;

    use async_trait::async_trait;
    use ic_ledger_core::Tokens;
    use ic_ledger_core::block::{BlockType, EncodedBlock};
    use ic_ledger_core::timestamp::TimeStamp;
    use ic_ledger_hash_of::HashOf;
    use ic_types::PrincipalId;
    use icp_ledger::{
        AccountIdentifier, Block, BlockIndex, DEFAULT_TRANSFER_FEE, Memo, TipOfChainRes,
    };
    use tokio::sync::{Notify, Semaphore};

    use crate::blocks::RosettaDbConfig;
    use crate::blocks_access::BlocksAccess;
    use crate::ledger_blocks_sync::LedgerBlocksSynchronizer;

    struct RangeOfBlocks {
        pub blocks: Vec<EncodedBlock>,
    }

    impl RangeOfBlocks {
        pub fn new(blocks: Vec<EncodedBlock>) -> Self {
            Self { blocks }
        }
    }

    #[async_trait]
    impl BlocksAccess for RangeOfBlocks {
        async fn query_raw_block(
            &self,
            height: BlockIndex,
        ) -> Result<Option<EncodedBlock>, String> {
            Ok(self.blocks.get(height as usize).cloned())
        }

        async fn query_tip(&self) -> Result<TipOfChainRes, String> {
            if self.blocks.is_empty() {
                Err("Not tip".to_string())
            } else {
                Ok(TipOfChainRes {
                    certification: None,
                    tip_index: (self.blocks.len() - 1) as u64,
                })
            }
        }

        async fn multi_query_blocks(
            self: Arc<Self>,
            range: Range<BlockIndex>,
        ) -> Result<Vec<EncodedBlock>, String> {
            Ok(self.blocks[range.start as usize..range.end as usize].to_vec())
        }
    }

    /// Serves blocks like `RangeOfBlocks`, but at most `max_blocks_per_fetch`
    /// at a time, and `multi_query_blocks` notifies `fetching` and then waits
    /// for a `release` permit before it returns them.
    struct GatedRangeOfBlocks {
        blocks: RangeOfBlocks,
        max_blocks_per_fetch: u64,
        fetching: Notify,
        release: Semaphore,
    }

    impl GatedRangeOfBlocks {
        pub fn new(blocks: Vec<EncodedBlock>, max_blocks_per_fetch: u64) -> Self {
            Self {
                blocks: RangeOfBlocks::new(blocks),
                max_blocks_per_fetch,
                fetching: Notify::new(),
                release: Semaphore::new(0),
            }
        }
    }

    #[async_trait]
    impl BlocksAccess for GatedRangeOfBlocks {
        async fn query_raw_block(
            &self,
            height: BlockIndex,
        ) -> Result<Option<EncodedBlock>, String> {
            self.blocks.query_raw_block(height).await
        }

        async fn query_tip(&self) -> Result<TipOfChainRes, String> {
            self.blocks.query_tip().await
        }

        async fn multi_query_blocks(
            self: Arc<Self>,
            range: Range<BlockIndex>,
        ) -> Result<Vec<EncodedBlock>, String> {
            self.fetching.notify_one();
            self.release.acquire().await.unwrap().forget();
            let end = range.end.min(range.start + self.max_blocks_per_fetch);
            Ok(self.blocks.blocks[range.start as usize..end as usize].to_vec())
        }
    }

    /// Serves blocks like `RangeOfBlocks`, but while `append_extra_block` is
    /// set, `multi_query_blocks` returns `extra_block` after the requested
    /// blocks, like a faulty replica answering the query.
    struct OverlongRangeOfBlocks {
        blocks: RangeOfBlocks,
        extra_block: EncodedBlock,
        append_extra_block: AtomicBool,
    }

    #[async_trait]
    impl BlocksAccess for OverlongRangeOfBlocks {
        async fn query_raw_block(
            &self,
            height: BlockIndex,
        ) -> Result<Option<EncodedBlock>, String> {
            self.blocks.query_raw_block(height).await
        }

        async fn query_tip(&self) -> Result<TipOfChainRes, String> {
            self.blocks.query_tip().await
        }

        async fn multi_query_blocks(
            self: Arc<Self>,
            range: Range<BlockIndex>,
        ) -> Result<Vec<EncodedBlock>, String> {
            let mut res = self.blocks.blocks[range.start as usize..range.end as usize].to_vec();
            if self.append_extra_block.load(Relaxed) {
                res.push(self.extra_block.clone());
            }
            Ok(res)
        }
    }

    async fn new_ledger_blocks_synchronizer(
        blocks: Vec<EncodedBlock>,
    ) -> LedgerBlocksSynchronizer<RangeOfBlocks> {
        new_ledger_blocks_synchronizer_with(Arc::new(RangeOfBlocks::new(blocks))).await
    }

    async fn new_ledger_blocks_synchronizer_with<B: BlocksAccess>(
        blocks_access: Arc<B>,
    ) -> LedgerBlocksSynchronizer<B> {
        LedgerBlocksSynchronizer::new(
            Some(blocks_access),
            /* store_location = */ None,
            /* store_max_blocks = */ None,
            /* verification_info = */ None,
            RosettaDbConfig::default_disabled(),
        )
        .await
        .unwrap()
    }

    async fn assert_synced<B: BlocksAccess>(
        blocks_sync: &LedgerBlocksSynchronizer<B>,
        blocks: &[EncodedBlock],
    ) {
        let actual_blocks = blocks_sync.read_blocks().await;
        for (idx, eb) in blocks.iter().enumerate() {
            let hb = actual_blocks.get_hashed_block(&(idx as u64)).unwrap();
            assert!(actual_blocks.is_verified_by_idx(&(idx as u64)).unwrap());
            assert_eq!(Block::block_hash(eb), Block::block_hash(&hb.block));
        }
    }

    fn dummy_block(parent_hash: Option<HashOf<EncodedBlock>>) -> EncodedBlock {
        let operation = match parent_hash {
            Some(_) => {
                let from = AccountIdentifier::new(PrincipalId::new_anonymous(), None);
                let to = AccountIdentifier::new(PrincipalId::new_node_test_id(1), None);
                let amount = Tokens::from_e8s(100_000);
                let fee = Tokens::from_e8s(10_000);
                icp_ledger::Operation::Transfer {
                    from,
                    to,
                    spender: None,
                    amount,
                    fee,
                }
            }
            None => {
                let to = AccountIdentifier::new(PrincipalId::new_anonymous(), None);
                let amount = Tokens::from_e8s(100_000_000_000_000);
                icp_ledger::Operation::Mint { amount, to }
            }
        };
        let timestamp = TimeStamp::from_nanos_since_unix_epoch(
            1656347498000000000, /* 27 June 2022 18:31:38 GMT+02:00 DST */
        );
        Block::new(
            parent_hash,
            operation,
            Memo(0),
            timestamp,
            timestamp,
            DEFAULT_TRANSFER_FEE,
        )
        .unwrap()
        .encode()
    }

    fn dummy_blocks(n: usize) -> Vec<EncodedBlock> {
        let mut res = vec![];
        let mut parent_hash = None;
        for _i in 0..n {
            let block = dummy_block(parent_hash);
            parent_hash = Some(Block::block_hash(&block));
            res.push(block);
        }
        res
    }

    #[tokio::test]
    async fn sync_empty_range_of_blocks() {
        let blocks_sync = new_ledger_blocks_synchronizer(vec![]).await;
        assert_eq!(
            None,
            blocks_sync
                .read_blocks()
                .await
                .get_first_hashed_block()
                .ok()
        );
    }

    #[tokio::test]
    async fn sync_all_blocks() {
        let blocks = dummy_blocks(2);
        let blocks_sync = new_ledger_blocks_synchronizer(blocks.clone()).await;
        blocks_sync
            .sync_blocks(Arc::new(AtomicBool::new(false)), None)
            .await
            .unwrap();
        let actual_blocks = blocks_sync.read_blocks().await;
        // there isn't a blocks.len() to use, so we check that the last index + 1 gives error and then we check the blocks
        for (idx, eb) in blocks.iter().enumerate() {
            let hb = actual_blocks.get_hashed_block(&(idx as u64)).unwrap();
            assert!(actual_blocks.is_verified_by_idx(&(idx as u64)).unwrap());
            assert_eq!(Block::block_hash(eb), Block::block_hash(&hb.block));
        }
    }

    #[tokio::test]
    async fn sync_blocks_in_2_steps() {
        let blocks = dummy_blocks(2);
        let blocks_sync = new_ledger_blocks_synchronizer(blocks.clone()).await;

        // sync 1
        blocks_sync
            .sync_blocks(Arc::new(AtomicBool::new(false)), Some(0))
            .await
            .unwrap();
        {
            let actual_blocks = blocks_sync.read_blocks().await;
            let hashed_blocks = actual_blocks.get_hashed_block(&0).unwrap();
            assert!(actual_blocks.is_verified_by_idx(&0).unwrap());
            assert_eq!(
                Block::block_hash(&blocks[0]),
                Block::block_hash(&hashed_blocks.block)
            );
        }

        // sync 2
        blocks_sync
            .sync_blocks(Arc::new(AtomicBool::new(false)), Some(1))
            .await
            .unwrap();
        {
            let actual_blocks = blocks_sync.read_blocks().await;
            let hashed_blocks = actual_blocks.get_hashed_block(&1).unwrap();
            assert!(actual_blocks.is_verified_by_idx(&1).unwrap());
            assert_eq!(
                Block::block_hash(&blocks[1]),
                Block::block_hash(&hashed_blocks.block)
            );
        }
    }

    #[tokio::test]
    async fn reading_blocks_does_not_wait_for_fetches() {
        let blocks = dummy_blocks(3);
        let blocks_access = Arc::new(GatedRangeOfBlocks::new(blocks.clone(), 1));
        let blocks_sync = new_ledger_blocks_synchronizer_with(blocks_access.clone()).await;

        let (synced, ()) = tokio::join!(
            blocks_sync.sync_blocks(Arc::new(AtomicBool::new(false)), None),
            async {
                for _ in &blocks {
                    blocks_access.fetching.notified().await;
                    let store = blocks_sync
                        .blockchain
                        .try_read()
                        .expect("reading blocks waited for a fetch");
                    // A sync of fewer blocks than it stores at once stores
                    // them all at the end.
                    assert!(store.get_latest_hashed_block().is_err());
                    drop(store);
                    blocks_access.release.add_permits(1);
                }
            },
        );
        synced.unwrap();
        assert_synced(&blocks_sync, &blocks).await;
    }

    #[tokio::test]
    async fn sync_stores_blocks_in_batches_and_verifies_them_at_the_end() {
        let blocks = dummy_blocks(5);
        let blocks_access = Arc::new(GatedRangeOfBlocks::new(blocks.clone(), 1));
        let mut blocks_sync = new_ledger_blocks_synchronizer_with(blocks_access.clone()).await;
        blocks_sync.database_write_blocks_batch_size = 2;

        let (synced, ()) = tokio::join!(
            blocks_sync.sync_blocks(Arc::new(AtomicBool::new(false)), None),
            async {
                // Let the sync fetch blocks 0 and 1, which it stores before it
                // fetches block 2.
                for _ in 0..2 {
                    blocks_access.fetching.notified().await;
                    blocks_access.release.add_permits(1);
                }
                blocks_access.fetching.notified().await;
                {
                    let store = blocks_sync.blockchain.try_read().unwrap();
                    assert_eq!(store.get_latest_hashed_block().unwrap().index, 1);
                    assert!(store.get_latest_verified_hashed_block().is_err());
                }
                blocks_access.release.add_permits(3);
            },
        );
        synced.unwrap();
        assert_synced(&blocks_sync, &blocks).await;
    }

    #[tokio::test]
    async fn sync_verifies_its_last_blocks_when_it_stores_them() {
        // The last batch ends at the tip.
        let blocks = dummy_blocks(4);
        let blocks_access = Arc::new(GatedRangeOfBlocks::new(blocks.clone(), 1));
        let mut blocks_sync = new_ledger_blocks_synchronizer_with(blocks_access.clone()).await;
        blocks_sync.database_write_blocks_batch_size = 2;

        let (synced, ()) = tokio::join!(
            blocks_sync.sync_blocks(Arc::new(AtomicBool::new(false)), None),
            async {
                for _ in 0..3 {
                    blocks_access.fetching.notified().await;
                    blocks_access.release.add_permits(1);
                }
                blocks_access.fetching.notified().await;
                // Let the sync fetch the last block while a reader holds the
                // read lock, so that it waits for the write lock to store the
                // block. Then read right after it stores the block, which is
                // also where the sync could be cancelled.
                let reader = blocks_sync.blockchain.try_read().unwrap();
                blocks_access.release.add_permits(1);
                while blocks_sync.blockchain.try_read().is_ok() {
                    tokio::task::yield_now().await;
                }
                drop(reader);
                let store = blocks_sync.blockchain.read().await;
                let latest = store.get_latest_hashed_block().unwrap();
                assert!(
                    store.is_verified_by_idx(&latest.index).unwrap(),
                    "the sync stored block {} without verifying it",
                    latest.index
                );
            },
        );
        synced.unwrap();
        assert_synced(&blocks_sync, &blocks).await;
    }

    #[tokio::test]
    async fn sync_without_new_blocks_does_not_wait_for_readers() {
        let blocks = dummy_blocks(2);
        let blocks_sync = new_ledger_blocks_synchronizer(blocks.clone()).await;
        let stopped = Arc::new(AtomicBool::new(false));
        blocks_sync
            .sync_blocks(stopped.clone(), None)
            .await
            .unwrap();

        let reader = blocks_sync.read_blocks().await;
        tokio::time::timeout(
            Duration::from_secs(10),
            blocks_sync.sync_blocks(stopped, None),
        )
        .await
        .expect("a sync without new blocks waited for a reader")
        .unwrap();
        drop(reader);
        assert_synced(&blocks_sync, &blocks).await;
    }

    #[tokio::test]
    async fn concurrent_syncs_store_each_block_once() {
        let blocks = dummy_blocks(2);
        let blocks_access = Arc::new(GatedRangeOfBlocks::new(blocks.clone(), 2));
        let blocks_sync = new_ledger_blocks_synchronizer_with(blocks_access.clone()).await;
        let stopped = Arc::new(AtomicBool::new(false));

        let (first, second, ()) = tokio::join!(
            blocks_sync.sync_blocks(stopped.clone(), None),
            blocks_sync.sync_blocks(stopped.clone(), None),
            async {
                // Let both syncs run until they wait, then let them both fetch.
                tokio::task::yield_now().await;
                blocks_access.release.add_permits(2);
            },
        );
        first.unwrap();
        second.unwrap();
        assert_synced(&blocks_sync, &blocks).await;
    }

    #[tokio::test]
    async fn sync_dropped_while_fetching_does_not_block_the_next_one() {
        let blocks = dummy_blocks(2);
        let blocks_access = Arc::new(GatedRangeOfBlocks::new(blocks.clone(), 2));
        let blocks_sync = new_ledger_blocks_synchronizer_with(blocks_access.clone()).await;
        let stopped = Arc::new(AtomicBool::new(false));

        // Drop a sync while it fetches blocks, like the watchdog aborting the
        // sync task.
        tokio::select! {
            _ = blocks_sync.sync_blocks(stopped.clone(), None) => {
                panic!("the sync finished without fetching blocks")
            }
            _ = blocks_access.fetching.notified() => {}
        }
        blocks_access.release.add_permits(1);
        tokio::time::timeout(
            Duration::from_secs(10),
            blocks_sync.sync_blocks(stopped, None),
        )
        .await
        .expect("a sync waited for a dropped sync")
        .unwrap();
        assert_synced(&blocks_sync, &blocks).await;
    }

    /// Test that a sync rejects a response with blocks past the requested
    /// range, storing none of them, and that the next honest sync succeeds.
    #[tokio::test]
    async fn sync_rejects_more_blocks_than_requested() {
        let blocks = dummy_blocks(3);
        let tip_hash = Block::block_hash(blocks.last().unwrap());
        let blocks_access = Arc::new(OverlongRangeOfBlocks {
            blocks: RangeOfBlocks::new(blocks.clone()),
            extra_block: dummy_block(Some(tip_hash)),
            append_extra_block: AtomicBool::new(true),
        });
        let blocks_sync = new_ledger_blocks_synchronizer_with(blocks_access.clone()).await;

        blocks_sync
            .sync_blocks(Arc::new(AtomicBool::new(false)), None)
            .await
            .unwrap_err();
        assert!(
            blocks_sync
                .read_blocks()
                .await
                .get_latest_hashed_block()
                .is_err()
        );

        blocks_access.append_extra_block.store(false, Relaxed);
        blocks_sync
            .sync_blocks(Arc::new(AtomicBool::new(false)), None)
            .await
            .unwrap();
        assert_synced(&blocks_sync, &blocks).await;
        assert_eq!(
            blocks_sync
                .read_blocks()
                .await
                .get_latest_hashed_block()
                .unwrap()
                .index,
            2
        );
    }
}
