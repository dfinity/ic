#[cfg(test)]
mod tests;

use crate::asset::{Asset, Erc20Asset, EthAsset};
use crate::attestation::AttestationRequest;
use crate::balance_scan::batcher::Delegation;
use crate::deposit_address::DepositAddress;
use crate::eth_rpc_client::responses::{TransactionReceipt, TransactionStatus};
use crate::logs::INFO;
use crate::numeric::{BlockNumber, Erc20Value, TransactionCount, TransactionNonce};
use crate::state::event::{AutomaticDeposit, DepositAddressRegistration, DepositAddressRegistry};
use crate::state::transactions::{
    ResubmitTransactionError, SweepId, SweepRequest, SweeperTransactionPipeline,
};
use crate::timed_sized_map::{Entry, InsertError, TimedSizedMap, Timestamp};
use crate::tx::{
    AuthorizationRequest, Finalized, GasFeeEstimate, Signed, SweepTransaction, TransactionSignature,
};
use ic_canister_log::log;
use ic_ethereum_types::Address;
use icrc_ledger_types::icrc1::account::Account;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::time::Duration;

/// Time window during which a registered ckERC20 deposit is kept armed.
pub const DEPOSIT_ADDRESS_SCAN_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// Gaps in seconds between consecutive balance scans of a deposit, indexed by the
/// number of scans already performed. The cadence bursts right after registration,
/// ramps up to five-minute gaps, then settles to hourly scans until the 24h window
/// closes. Once the schedule is exhausted the deposit is no longer scanned (it
/// expires at 24h anyway).
const SCAN_GAP_SECS: [u64; 33] = [
    // Burst then ramp: cumulative 1_800s (30min) over the first ten scans.
    30, 30, 60, 120, 120, 240, 300, 300, 300, 300,
    // Hourly tail up to the 24h window: 23 more scans of 3_600s (82_800s), for a
    // cumulative 84_600s (23.5h) including the burst/ramp above.
    3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600, 3600,
    3600, 3600, 3600, 3600, 3600, 3600, 3600,
];

/// Approximate post-merge Ethereum block time, used to convert elapsed blocks
/// into elapsed seconds against [`SCAN_GAP_SECS`].
const SECS_PER_BLOCK: u64 = 12;

// Ethereum blocktime is 12s (on average), so that there are 7_200 blocks per day.
// Use 1 transaction per block to a minter-controlled address as a crude upper-bound.
const MAX_ACTIVE_DEPOSITS: NonZeroUsize = NonZeroUsize::new(7_000).unwrap();

/// Maximum number of assets (ETH and ERC-20 tokens together) a single account may have armed at
/// once. Bounds an account's share of every scan tick, so a caller cannot arm the whole supported
/// set.
const MAX_ASSETS_PER_ACCOUNT: usize = 5;

/// Number of armed pairs below which arming one more is free. Above it, every registration pays
/// [`registration_price`] in cycles, so filling the watchlist costs whoever fills it.
pub const FREE_ACTIVE_DEPOSITS: usize = 100;

/// Cycles charged for the first registration above [`FREE_ACTIVE_DEPOSITS`]. Scanning one pair
/// for its whole window costs the minter a few billion cycles when its balance reads are batched
/// with others, which is always the case once the free slots are taken.
pub const BASE_REGISTRATION_PRICE: u128 = 10_000_000_000;

/// Number of armed pairs over which the registration price doubles. Filling the watchlist up to
/// [`MAX_ACTIVE_DEPOSITS`] then costs about twice the doubling interval times the last price paid.
const REGISTRATION_PRICE_DOUBLING_INTERVAL: usize = 500;

/// Cycles charged to arm one more pair while `armed` pairs are armed: nothing below
/// [`FREE_ACTIVE_DEPOSITS`], then [`BASE_REGISTRATION_PRICE`] doubling every
/// [`REGISTRATION_PRICE_DOUBLING_INTERVAL`] pairs.
pub fn registration_price(armed: usize) -> u128 {
    match armed.checked_sub(FREE_ACTIVE_DEPOSITS) {
        None => 0,
        Some(paid) => {
            let doublings =
                u32::try_from(paid / REGISTRATION_PRICE_DOUBLING_INTERVAL).unwrap_or(u32::MAX);
            let factor = 1_u128.checked_shl(doublings).unwrap_or(u128::MAX);
            BASE_REGISTRATION_PRICE.saturating_mul(factor)
        }
    }
}

/// Registry of minter-controlled ckERC20 deposits, each a user account paired with an
/// ERC-20 token it wants to deposit. Every account's tokens share one deposit address,
/// derived individually for the account; this in particular enables deposits from
/// central exchanges (CEX), which send from an address the user does not control.
///
/// A `deposit_erc20` request arms an `(account, token)` pair by adding it to a bounded,
/// time-expiring watchlist. Scanning those pairs and minting the corresponding ckERC20
/// is future work (DEFI-2927).
#[derive(Clone, PartialEq, Debug)]
pub struct AutomaticDeposits {
    watchlist: TimedSizedMap<DepositRequest, ScanProgress>,
    /// Funded `(account, token)` pairs moved out of the watchlist, awaiting sweeping,
    /// keyed by the funded [`DepositRequest`]; each holds one [`SweepEntry`].
    sweep: BTreeMap<DepositRequest, SweepEntry>,
    /// Attestations the minter has signed, keyed by exactly what each one signed. An attestation
    /// binds an account to one chain and one helper deployment and never expires, so a later sweep
    /// of the same address reuses it instead of paying for another threshold-ECDSA signature; a new
    /// helper deployment yields a different key and simply misses.
    ///
    /// Nothing prunes this map: it grows with the number of accounts that have ever been swept, and
    /// entries naming a retired helper stay behind forever. [`Self::attestations_len`] is exported
    /// as a metric so that growth is visible before it needs bounding.
    attestations: BTreeMap<AttestationRequest, TransactionSignature>,
    /// Delegation authorizations the minter has signed, keyed by exactly what each one signed. A
    /// signature only delegates the chain, the sweeper contract and the nonce its request names, so
    /// re-pointing the minter at another sweeper contract misses this map rather than reusing a
    /// tuple that delegates the old one.
    ///
    /// Nothing prunes this map: it grows with the number of accounts that have ever been swept, and
    /// entries naming a retired helper stay behind forever. [`Self::authorizations_len`] is
    /// exported as a metric so that growth is visible before it needs bounding.
    authorizations: BTreeMap<AuthorizationRequest, TransactionSignature>,
    /// The nonce each deposit address' next authorization must spend, for the addresses a sweep has
    /// already delegated. Absent means zero: an address no finalized sweep has carried an
    /// authorization for is still at the nonce it was derived with.
    ///
    /// A counter, not a chain read: it advances by one for every finalized sweep that carried an
    /// authorization at the nonce tracked here, whether the EVM applied or skipped it. The minter
    /// alone holds the key to a deposit address and only ever signs at the tracked nonce, so the
    /// counter never runs ahead of the address' nonce on chain. It can run behind it: every signed
    /// authorization is public through `get_events`, and EIP-7702 lets anyone send one, so an
    /// authorization a stranger applied moves the address without moving the counter. The next
    /// sweep carrying an authorization then spends a nonce the chain has passed, is skipped, and
    /// still advances the counter, so a rotation lands one sweep late rather than never.
    delegation_nonces: BTreeMap<DepositAddress, TransactionNonce>,
    /// The dedicated sweeper address' transaction pipeline: sweeps sent from the sweeper address on
    /// its own nonce sequence, independent of the main-address withdrawal pipeline.
    sweeper_transactions: SweeperTransactionPipeline,
    /// How many deposits the balance scan found at or above their asset's minimum, i.e. how many
    /// pairs have ever entered the sweep queue. Every event the log replays bumps it, so an upgrade
    /// restores it rather than resetting it, as it does for the two sweep counters below.
    balance_scan_candidates: u64,
    /// How many sweeps finalized, by receipt. A failed sweep moved nothing and dropped every
    /// deposit it named, so the two apart say whether a rising queue is being drained or discarded.
    successful_sweeps: u64,
    failed_sweeps: u64,
}

impl AutomaticDeposits {
    pub fn new(initial_sweeper_nonce: TransactionNonce) -> Self {
        Self {
            sweeper_transactions: SweeperTransactionPipeline::new(initial_sweeper_nonce),
            ..Default::default()
        }
    }

    /// The sweeper address' pipeline, whose receipt fetch the sweeper round drives.
    pub fn sweeper_pipeline(&self) -> &SweeperTransactionPipeline {
        &self.sweeper_transactions
    }

    pub fn sweeper_pipeline_mut(&mut self) -> &mut SweeperTransactionPipeline {
        &mut self.sweeper_transactions
    }

    pub fn has_pending_sweeps(&self) -> bool {
        self.sweeper_transactions.has_pending_requests()
    }

    pub fn is_sent_sweep_tx_empty(&self) -> bool {
        self.sweeper_transactions.is_sent_tx_empty()
    }

    pub fn next_sweeper_transaction_nonce(&self) -> TransactionNonce {
        self.sweeper_transactions.next_transaction_nonce()
    }

    pub fn update_next_sweeper_transaction_nonce(&mut self, new_nonce: TransactionNonce) {
        self.sweeper_transactions
            .update_next_transaction_nonce(new_nonce)
    }

    pub fn sweep_requests_batch(&self, requested_batch_size: usize) -> Vec<SweepRequest> {
        self.sweeper_transactions
            .requests_batch(requested_batch_size)
    }

    pub fn create_resubmit_sweep_transactions(
        &self,
        latest_transaction_count: TransactionCount,
        current_gas_fee: GasFeeEstimate,
    ) -> Vec<Result<(SweepId, SweepTransaction), ResubmitTransactionError<SweepId>>> {
        self.sweeper_transactions
            .create_resubmit_transactions(latest_transaction_count, current_gas_fee)
    }

    pub fn sweep_transactions_to_sign_batch(
        &self,
        batch_size: usize,
    ) -> Vec<(SweepId, SweepTransaction)> {
        self.sweeper_transactions
            .transactions_to_sign_batch(batch_size)
    }

    pub fn sweep_transactions_to_send_batch(
        &self,
        latest_transaction_count: TransactionCount,
        batch_size: usize,
    ) -> Vec<Signed<SweepTransaction>> {
        self.sweeper_transactions
            .transactions_to_send_batch(latest_transaction_count, batch_size)
    }

    pub fn queued_sweep_requests_len(&self) -> usize {
        self.sweeper_transactions.requests_len()
    }

    pub fn created_sweep_tx_excluding_resubmissions_len(&self) -> usize {
        self.sweeper_transactions
            .created_tx_excluding_resubmissions_len()
    }

    pub fn sent_sweep_tx_nonces_len(&self) -> usize {
        self.sweeper_transactions.sent_tx_nonces_len()
    }

    pub fn sent_sweep_tx_transactions_len(&self) -> usize {
        self.sweeper_transactions.sent_tx_transactions_len()
    }

    pub fn record_sweep_request(&mut self, request: SweepRequest) {
        self.sweeper_transactions.record_request(request)
    }

    /// The request of a sweep the pipeline has taken up, still available once the sweep finalizes.
    pub fn processed_sweep_request(&self, id: &SweepId) -> Option<&SweepRequest> {
        self.sweeper_transactions.get_processed_request(id)
    }

    pub fn reschedule_sweep_request(&mut self, id: SweepId) {
        self.sweeper_transactions.reschedule_request(id)
    }

    pub fn record_created_sweep_transaction(&mut self, id: SweepId, transaction: SweepTransaction) {
        self.sweeper_transactions
            .record_created_transaction(id, transaction)
    }

    pub fn record_signed_sweep_transaction(
        &mut self,
        signed_transaction: Signed<SweepTransaction>,
    ) {
        self.sweeper_transactions
            .record_signed_transaction(signed_transaction)
    }

    pub fn record_resubmit_sweep_transaction(&mut self, new_tx: SweepTransaction) {
        self.sweeper_transactions
            .record_resubmit_transaction(new_tx)
    }

    /// Finalize `id`'s transaction and release the deposits it held, whichever way it went: they
    /// leave the queue on success because the funds moved, and on failure because the minter does
    /// not retry them.
    ///
    /// Each authorization the sweep carried at the nonce its address had reached applied, so that
    /// address advances by one — whatever the receipt says, since an authorization applies before
    /// the call it rides with and survives its revert. An authorization carried at any other nonce
    /// was skipped and moves nothing, which is what makes re-sending one harmless.
    ///
    /// # Panics
    ///
    /// If the sweep has no processed request, or a deposit it named is not queued or is held by
    /// another sweep. Each means the queue has stopped describing which sweep owns which funds.
    pub fn record_finalized_sweep_transaction(
        &mut self,
        id: SweepId,
        receipt: &TransactionReceipt,
    ) -> Finalized<SweepTransaction> {
        let finalized = self
            .sweeper_transactions
            .record_finalized_transaction(id, receipt);
        let request = self
            .sweeper_transactions
            .get_processed_request(&id)
            .expect("BUG: missing sweep request");
        let asset = request.asset;
        let accounts: Vec<_> = request.items.iter().map(|item| item.item.account).collect();
        let applied_authorizations: Vec<_> = request
            .items
            .iter()
            .filter_map(|item| {
                let spent = item.authorization.as_ref()?.nonce;
                let tracked = self.delegation_nonce(&item.item.deposit);
                assert!(
                    spent <= tracked,
                    "BUG: {id:?} carried an authorization of {} at nonce {spent:?}, ahead of the nonce {tracked:?} the minter tracks for it, which only the authorizations its own finalized sweeps carried move",
                    item.item.deposit.as_address()
                );
                (spent == tracked).then_some((item.item.deposit, spent))
            })
            .collect();

        for (address, spent) in applied_authorizations {
            self.delegation_nonces.insert(
                address,
                spent
                    .checked_increment()
                    .expect("BUG: a deposit address cannot spend its last nonce"),
            );
        }

        match receipt.status {
            TransactionStatus::Success => {
                self.successful_sweeps = self.successful_sweeps.saturating_add(1)
            }
            TransactionStatus::Failure => self.failed_sweeps = self.failed_sweeps.saturating_add(1),
        }

        for account in accounts {
            let request = DepositRequest::new(account, asset);
            let entry = self
                .sweep
                .remove(&request)
                .unwrap_or_else(|| panic!("BUG: {request:?} is not queued for sweeping"));
            assert_eq!(
                entry.swept_by,
                Some(id),
                "BUG: {request:?} is not held by sweep {id:?}"
            );
            if receipt.status == TransactionStatus::Failure {
                log!(
                    INFO,
                    "[record_finalized_sweep_transaction]: DROPPING {request:?} from the sweep queue: {id:?} failed and the minter does not retry. Its {:?} stays at {}, and reaching it again needs the pair armed afresh.",
                    entry.scanned_balance,
                    entry.address
                );
            }
        }
        finalized
    }

    /// Equality as replay defines it: the sweeper pipeline reorders its queue without recording an
    /// event, so it compares itself rather than being compared field by field.
    pub fn is_equivalent_to(&self, other: &Self) -> Result<(), String> {
        use ic_utils_ensure::ensure_eq;

        let Self {
            watchlist,
            sweep,
            attestations,
            authorizations,
            delegation_nonces,
            sweeper_transactions,
            balance_scan_candidates,
            successful_sweeps,
            failed_sweeps,
        } = self;

        ensure_eq!(watchlist, &other.watchlist);
        ensure_eq!(sweep, &other.sweep);
        ensure_eq!(attestations, &other.attestations);
        ensure_eq!(authorizations, &other.authorizations);
        ensure_eq!(delegation_nonces, &other.delegation_nonces);
        ensure_eq!(balance_scan_candidates, &other.balance_scan_candidates);
        ensure_eq!(successful_sweeps, &other.successful_sweeps);
        ensure_eq!(failed_sweeps, &other.failed_sweeps);
        sweeper_transactions.is_equivalent_to(&other.sweeper_transactions)
    }

    /// The signature already stored for `request`, if any: signing another would cost a
    /// threshold-ECDSA signature for the same digest.
    pub fn attestation(&self, request: &AttestationRequest) -> Option<&TransactionSignature> {
        self.attestations.get(request)
    }

    pub fn record_attestation(
        &mut self,
        request: AttestationRequest,
        signature: TransactionSignature,
    ) {
        self.attestations.insert(request, signature);
    }

    /// The authorization already stored for `account`, if any: signing another would cost a
    /// threshold-ECDSA signature for the same tuple.
    pub fn authorization(&self, request: &AuthorizationRequest) -> Option<&TransactionSignature> {
        self.authorizations.get(request)
    }

    pub fn record_authorization(
        &mut self,
        request: AuthorizationRequest,
        signature: TransactionSignature,
    ) {
        self.authorizations.insert(request, signature);
    }

    /// What each of `targets` needs from a sweep calling `delegate` on `chain_id`, decided from the
    /// delegation `delegations` read on chain for its address: no authorization at all once the
    /// address is delegated to that contract, otherwise the authorization naming the chain, the
    /// contract, and the nonce the authorization must spend. The batch names the contract it
    /// decided against, so the sweep can refuse to call any other.
    ///
    /// A target whose address holds contract code, or whose delegation the read did not yield, is
    /// left out rather than swept: no authorization can be applied to the first, and the second is
    /// unknown ground. Both stay queued for a later tick.
    ///
    /// An authorization is signed for the nonce the minter tracks for the address, which is the
    /// nonce the address has reached on chain: zero until a sweep has delegated it, one more per
    /// authorization of the minter's that has applied since. That is what rotates an address
    /// delegated to another contract onto the configured one — the protocol applies an
    /// authorization only at the authority's current nonce, so a rotation signed for zero would be
    /// skipped forever. Two sweeps carrying the same authorization stay correct in any order they
    /// land: the second one is skipped.
    pub fn sweep_delegations(
        &self,
        targets: &[SweepTarget],
        delegations: &BTreeMap<DepositAddress, Delegation>,
        chain_id: u64,
        delegate: Address,
    ) -> DelegatedSweepBatch {
        let authorize = |target: &SweepTarget, nonce| {
            Some(AuthorizationRequest::new(
                target.account(),
                chain_id,
                delegate,
                nonce,
            ))
        };
        let targets = targets
            .iter()
            .filter_map(|target| {
                let authorization = match delegations.get(&target.address()) {
                    Some(Delegation::Delegated(installed)) if *installed == delegate => None,
                    Some(Delegation::NotDelegated) | Some(Delegation::Delegated(_)) => {
                        authorize(target, self.delegation_nonce(&target.address()))
                    }
                    Some(Delegation::Other) | None => {
                        log!(
                            INFO,
                            "[sweep_delegations]: LEAVING OUT {}: its delegation is unknown or it holds contract code",
                            target.address().as_address()
                        );
                        return None;
                    }
                };
                Some(DelegatedSweepTarget {
                    target: *target,
                    authorization,
                })
            })
            .collect();
        DelegatedSweepBatch { delegate, targets }
    }

    /// The nonce the next authorization of `address` must be signed for, which is the nonce
    /// the address has reached on chain: zero until a sweep has delegated it, and one more per
    /// authorization of the minter's that applied to it since.
    pub fn delegation_nonce(&self, address: &DepositAddress) -> TransactionNonce {
        self.delegation_nonces
            .get(address)
            .copied()
            .unwrap_or(TransactionNonce::ZERO)
    }

    /// Arm the `(account, asset)` pair, whose deposit `address` is derived for `account`.
    ///
    /// Returns the watched pair together with the timestamp until which a deposit to it is
    /// guaranteed to be noticed. Re-registering a pair that is still armed returns the
    /// already-stored request and its original validity window without re-arming it, fails with
    /// [`RegisterDepositError::TooManyAssetsForAccount`] when the account already has
    /// [`MAX_ASSETS_PER_ACCOUNT`] assets armed, and with
    /// [`RegisterDepositError::TooManyActiveDeposits`] when the watchlist is full of live entries.
    ///
    /// # Panics
    ///
    /// If the pair already has funds queued for sweeping.
    pub fn watch_deposit(
        &mut self,
        now: Timestamp,
        account: Account,
        asset: Asset,
        address: DepositAddress,
    ) -> Result<Entry<ScanProgress>, RegisterDepositError> {
        let request = DepositRequest::new(account, asset);
        assert!(
            !self.sweep.contains_key(&request),
            "BUG: cannot arm {request:?}, it already has funds queued for sweeping"
        );
        if self.watchlist.get_entry(now, &request).is_none()
            && self.armed_asset_count(now, &account) >= MAX_ASSETS_PER_ACCOUNT
        {
            return Err(RegisterDepositError::TooManyAssetsForAccount);
        }
        match self
            .watchlist
            .insert(now, request, ScanProgress::from(address))
        {
            Ok(_) | Err(InsertError::AlreadyPresent { .. }) => {
                let entry = self
                    .watchlist
                    .get_entry(now, &request)
                    .expect("BUG: the entry is live right after insert or AlreadyPresent");
                Ok(entry.clone())
            }
            Err(InsertError::AtCapacity { .. }) => Err(RegisterDepositError::TooManyActiveDeposits),
        }
    }

    /// The number of assets `account` currently has armed (live as of `now`).
    fn armed_asset_count(&self, now: Timestamp, account: &Account) -> usize {
        self.armed_iter(now)
            .filter(|(request, _)| &request.account == account)
            .count()
    }

    /// Every `(account, asset)` pair still armed as of `now`, i.e. whose scan window is open.
    fn armed_iter(
        &self,
        now: Timestamp,
    ) -> impl Iterator<Item = (&DepositRequest, &Entry<ScanProgress>)> {
        self.watchlist
            .iter()
            .filter(move |(_, entry)| entry.expires_at >= now)
    }

    /// Rebuild the watchlist exactly from a registry previously produced by
    /// [`Self::watchlist_snapshot`], replacing any existing watchlist content.
    ///
    /// The watchlist is restored verbatim under the limits recorded in the
    /// registry (`scan_window_nanos`, `capacity`), not the current code
    /// constants: entries keep their stored expiry (no clamping), expired
    /// entries are preserved (no eviction), and the entry count may exceed
    /// `capacity` (no admission check). This makes the restored state equal to
    /// the one that produced the registry, which the event-log equivalence
    /// check relies on. Changing the limits across versions is future work.
    ///
    /// The sweep queue is deliberately left untouched: it is reconstructed from
    /// the mid-stream `AutomaticDepositReceived` events that precede the final snapshot
    /// event in the log, so clearing it here would wipe them.
    pub fn rebuild_watchlist(&mut self, registry: &DepositAddressRegistry) {
        let ttl = Duration::from_nanos(registry.scan_window_nanos);
        let capacity = NonZeroUsize::new(usize::try_from(registry.capacity).unwrap_or(usize::MAX))
            .expect("BUG: deposit address registry capacity must be non-zero");
        let entries = registry.registrations.iter().map(|deposit| {
            (
                DepositRequest::new(
                    Account {
                        owner: deposit.owner,
                        subaccount: deposit.subaccount,
                    },
                    deposit.asset,
                ),
                Entry {
                    value: ScanProgress {
                        address: deposit.address,
                        last_scanned_block: deposit.last_scanned_block,
                        scan_count: deposit.scan_count,
                    },
                    expires_at: deposit.expires_at_nanos,
                },
            )
        });
        self.watchlist = TimedSizedMap::from_ordered_entries(ttl, capacity, entries);
    }

    /// The live [`ScanTarget`]s that are due for a balance scan as of the given latest block
    /// height, using elapsed blocks as a proxy for elapsed time against the backoff schedule,
    /// partitioned by the asset kind whose batcher can read them. `now` filters expired entries.
    ///
    /// Each target carries everything a scan of it needs (address, scan count), so the scanner
    /// never looks the entry up again: a scan spans several await points, and a concurrent
    /// [`Self::watch_deposit`] can evict an entry whose window closed at any of them — re-reading
    /// it could come back empty and drop funds already observed on-chain.
    pub fn due_scan_targets(&self, now: Timestamp, latest_block: BlockNumber) -> ScanTargets {
        let mut targets = ScanTargets::default();
        for (request, entry) in self.watchlist.iter() {
            if entry.expires_at < now {
                continue;
            }
            let progress = &entry.value;
            let due = match progress.last_scanned_block {
                None => true,
                Some(last_scanned_block) => {
                    let index = (progress.scan_count as usize).saturating_sub(1);
                    index < SCAN_GAP_SECS.len() && {
                        let elapsed_blocks = latest_block
                            .checked_sub(last_scanned_block)
                            .unwrap_or(BlockNumber::ZERO);
                        let elapsed_secs = u64::try_from(elapsed_blocks.into_inner())
                            .unwrap_or(u64::MAX)
                            .saturating_mul(SECS_PER_BLOCK);
                        elapsed_secs >= SCAN_GAP_SECS[index]
                    }
                }
            };
            if !due {
                continue;
            }
            match request.asset {
                Asset::Erc20(token) => targets.erc20.push(ScanTarget {
                    account: request.account,
                    asset: Erc20Asset::new(token),
                    address: progress.address,
                    scan_count: progress.scan_count,
                }),
                Asset::Eth => targets.eth.push(ScanTarget {
                    account: request.account,
                    asset: EthAsset,
                    address: progress.address,
                    scan_count: progress.scan_count,
                }),
            }
        }
        targets
    }

    /// The live watchlist entry for the `(account, token)` pair, or `None` if the pair is not
    /// currently armed (absent or expired as of `now`).
    pub fn get_entry(
        &self,
        now: Timestamp,
        request: &DepositRequest,
    ) -> Option<&Entry<ScanProgress>> {
        self.watchlist.get_entry(now, request)
    }

    /// Record that the pair's deposit address was scanned at `block`, advancing it along the
    /// backoff schedule (`last_scanned_block = block`, `scan_count += 1`). No-op if the pair is
    /// no longer live as of `now` (expired or evicted).
    pub fn record_scan(&mut self, now: Timestamp, request: &DepositRequest, block: BlockNumber) {
        if let Some(progress) = self.watchlist.get_value_mut(now, request) {
            progress.last_scanned_block = Some(block);
            progress.scan_count = progress.scan_count.saturating_add(1);
        }
    }

    /// Record an [`AutomaticDeposit`]: drop the funded `(account, token)` pair from the watchlist
    /// (if still present) and queue it in the sweep queue. Removing the watchlist entry is a no-op
    /// on replay (the watchlist is only rebuilt by the final snapshot event), which is intended.
    ///
    /// # Panics
    ///
    /// If `(account, token)` is already queued. A funded pair leaves the watchlist and is never
    /// re-scanned, so each pair reaches the queue at most once; a second entry means the log
    /// records the same funds twice, leaving `scanned_balance` — what the sweeper acts on —
    /// ambiguous.
    ///
    /// Note the blast radius: [`apply_state_transition`] runs on replay as well as live, so this
    /// panic traps `post_upgrade` and no upgrade succeeds until a repairing version ships. That is
    /// deliberate — a corrupt event log should be loud rather than silently resolved by picking one
    /// of the two records — and matches how the sibling handlers there treat a log that violates a
    /// state invariant (see [`replay_events`]).
    ///
    /// [`apply_state_transition`]: crate::state::audit::apply_state_transition
    /// [`replay_events`]: crate::state::audit::replay_events
    pub fn record_automatic_deposit_received(&mut self, deposit: &AutomaticDeposit) {
        let account = Account {
            owner: deposit.owner,
            subaccount: deposit.subaccount,
        };
        let request = DepositRequest::new(account, deposit.asset);
        self.watchlist.remove(&request);
        let previous = self.sweep.insert(
            request,
            SweepEntry {
                address: deposit.address,
                last_scanned_block: deposit.last_scanned_block,
                scan_count: deposit.scan_count,
                scanned_balance: deposit.scanned_balance,
                swept_by: None,
            },
        );
        assert!(
            previous.is_none(),
            "BUG: sweep queue already has an entry for account {account:?} asset {}",
            deposit.asset
        );
        self.balance_scan_candidates = self.balance_scan_candidates.saturating_add(1);
    }

    /// Snapshot of the watchlist, faithful enough to reconstruct it exactly via
    /// [`Self::rebuild_watchlist`]: it records the current limits and lists every
    /// watchlist entry (live and expired-but-unevicted) in time-index order. The sweep
    /// queue is not part of the snapshot; it is event-sourced via `AutomaticDepositReceived`
    /// events.
    pub fn watchlist_snapshot(&self) -> DepositAddressRegistry {
        let registrations = self
            .watchlist
            .iter_by_expiry()
            .map(|(request, deposit)| DepositAddressRegistration {
                owner: request.account.owner,
                subaccount: request.account.subaccount,
                asset: request.asset,
                address: deposit.value.address,
                expires_at_nanos: deposit.expires_at,
                last_scanned_block: deposit.value.last_scanned_block,
                scan_count: deposit.value.scan_count,
            })
            .collect();
        DepositAddressRegistry {
            scan_window_nanos: u64::try_from(self.watchlist.ttl().as_nanos()).unwrap_or(u64::MAX),
            capacity: self.watchlist.capacity().get() as u64,
            registrations,
        }
    }

    pub fn watchlist_len(&self) -> usize {
        self.watchlist.len()
    }

    /// How many `(account, asset)` pairs are armed and still being scanned as of `now`. No greater
    /// than [`Self::watchlist_len`], which also counts entries whose window has closed but that
    /// nothing has evicted yet.
    pub fn armed_len(&self, now: Timestamp) -> usize {
        self.armed_iter(now).count()
    }

    /// Cycles charged to arm one more pair as of `now`, given how many pairs are armed then.
    pub fn next_registration_price(&self, now: Timestamp) -> u128 {
        registration_price(self.armed_len(now))
    }

    /// How long the oldest still-armed pair has been waiting for a deposit to be detected, or
    /// `None` when nothing is armed. Every pair is armed for the same window, so the oldest is the
    /// one expiring first.
    pub fn longest_armed_age(&self, now: Timestamp) -> Option<Duration> {
        let window_nanos = u64::try_from(self.watchlist.ttl().as_nanos()).unwrap_or(u64::MAX);
        let expires_at = self
            .armed_iter(now)
            .map(|(_, entry)| entry.expires_at)
            .min()?;
        let armed_at = expires_at.as_nanos().saturating_sub(window_nanos);
        Some(Duration::from_nanos(
            now.as_nanos().saturating_sub(armed_at),
        ))
    }

    pub fn sweep_len(&self) -> usize {
        self.sweep.len()
    }

    /// When the oldest sweep still awaiting finalization was decided, or `None` when every sweep
    /// the pipeline holds has finalized.
    pub fn oldest_unfinalized_sweep(&self) -> Option<u64> {
        self.sweeper_transactions
            .oldest_unfinalized_request_timestamp()
    }

    pub fn balance_scan_candidates(&self) -> u64 {
        self.balance_scan_candidates
    }

    pub fn successful_sweeps(&self) -> u64 {
        self.successful_sweeps
    }

    pub fn failed_sweeps(&self) -> u64 {
        self.failed_sweeps
    }

    pub fn attestations_len(&self) -> usize {
        self.attestations.len()
    }

    pub fn authorizations_len(&self) -> usize {
        self.authorizations.len()
    }

    pub fn delegation_nonces_len(&self) -> usize {
        self.delegation_nonces.len()
    }

    /// Where `request`'s deposit currently stands, or `None` if the pair is neither armed nor has
    /// funds queued for sweeping (so it must be registered). Reports
    /// [`DepositStage::AwaitingSweep`] once funds have been detected and queued, otherwise
    /// [`DepositStage::Scanning`] while the address is armed and being scanned as of `now`.
    pub fn deposit_status(
        &self,
        now: Timestamp,
        request: &DepositRequest,
    ) -> Option<DepositStatusInfo> {
        if let Some(entry) = self.sweep.get(request) {
            return Some(DepositStatusInfo {
                address: entry.address,
                stage: DepositStage::AwaitingSweep {
                    scanned_balance: entry.scanned_balance,
                    detected_at_block: entry.last_scanned_block,
                },
            });
        }
        self.get_entry(now, request).map(|entry| DepositStatusInfo {
            address: entry.value.address,
            stage: DepositStage::Scanning {
                valid_until: entry.expires_at,
                last_scanned_block: entry.value.last_scanned_block,
                scan_count: entry.value.scan_count,
            },
        })
    }

    /// The queued deposits a sweep could take next, batched by asset, skipping those a sweep
    /// already holds: taking them twice would move a balance the minter has already accounted for.
    pub fn requests_batch(&self, requested_batch_size: usize) -> BTreeMap<Asset, Vec<SweepTarget>> {
        let mut batches = BTreeMap::new();
        for (deposit_request, sweep_entry) in
            self.sweep.iter().filter(|(_, entry)| entry.is_sweepable())
        {
            let batch: &mut Vec<_> = batches.entry(deposit_request.asset).or_default();
            if batch.len() < requested_batch_size {
                batch.push(SweepTarget {
                    account: deposit_request.account,
                    address: sweep_entry.address,
                });
            }
        }
        batches
    }

    /// Record that `sweep_id` took these accounts' deposits of `asset`: each leaves the pool of
    /// sweepable entries until the sweep is done with it.
    ///
    /// # Panics
    ///
    /// If a deposit is not queued, or another sweep already took it. Either means the queue no
    /// longer describes which sweep owns which funds.
    pub fn record_sweep_scheduled(
        &mut self,
        sweep_id: SweepId,
        asset: Asset,
        accounts: impl IntoIterator<Item = Account>,
    ) {
        for account in accounts {
            let request = DepositRequest::new(account, asset);
            let entry = self
                .sweep
                .get_mut(&request)
                .unwrap_or_else(|| panic!("BUG: {request:?} is not queued for sweeping"));
            assert_eq!(
                entry.swept_by, None,
                "BUG: {request:?} was already taken by another sweep"
            );
            entry.swept_by = Some(sweep_id);
        }
    }
}

impl Default for AutomaticDeposits {
    fn default() -> Self {
        Self {
            watchlist: TimedSizedMap::new(DEPOSIT_ADDRESS_SCAN_WINDOW, MAX_ACTIVE_DEPOSITS),
            sweep: BTreeMap::new(),
            attestations: BTreeMap::new(),
            authorizations: BTreeMap::new(),
            delegation_nonces: BTreeMap::new(),
            sweeper_transactions: SweeperTransactionPipeline::new(TransactionNonce::ZERO),
            balance_scan_candidates: 0,
            successful_sweeps: 0,
            failed_sweeps: 0,
        }
    }
}

/// What `deposit_erc20` and `deposit_eth` ask for, and the unit of registration, scanning, and
/// sweeping: a user `account` paired with the [`Asset`] it intends to deposit. Nothing has been
/// deposited yet — the request only arms the pair so a later deposit to it is noticed.
///
/// All of an account's assets share one derived deposit address, but each pair is armed, scanned,
/// and swept independently.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub struct DepositRequest {
    account: Account,
    asset: Asset,
}

impl DepositRequest {
    pub fn new(account: Account, asset: Asset) -> Self {
        Self { account, asset }
    }

    pub fn account(&self) -> Account {
        self.account
    }

    pub fn asset(&self) -> Asset {
        self.asset
    }
}

/// Where a deposit pair currently stands, in the minter's own types: the candid layer shapes
/// it per endpoint (the ERC-20 status names a contract, the ETH one does not).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DepositStatusInfo {
    pub address: DepositAddress,
    pub stage: DepositStage,
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum DepositStage {
    Scanning {
        valid_until: Timestamp,
        last_scanned_block: Option<BlockNumber>,
        scan_count: u32,
    },
    AwaitingSweep {
        scanned_balance: Erc20Value,
        detected_at_block: BlockNumber,
    },
}

/// Why arming a deposit pair was refused.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum RegisterDepositError {
    TooManyAssetsForAccount,
    TooManyActiveDeposits,
    KeyNotInitialized,
    /// The caller attached fewer cycles than the registration costs.
    InsufficientCycles {
        expected: u128,
        received: u128,
    },
}

/// The due targets of one balance-scan tick, partitioned by asset kind: each vector can only
/// be fed to the batcher that reads its kind's balances.
#[derive(Default, Debug)]
pub struct ScanTargets {
    pub erc20: Vec<ScanTarget<Erc20Asset>>,
    pub eth: Vec<ScanTarget<EthAsset>>,
}

impl ScanTargets {
    pub fn is_empty(&self) -> bool {
        self.erc20.is_empty() && self.eth.is_empty()
    }
}

/// A deposit pair due for a balance scan, carrying everything a scan of it needs read off the
/// watchlist up front: the deposit `address` derived for its account and the `scan_count` before
/// this scan. Self-contained so the scanner never re-reads the watchlist (which a concurrent
/// arming could have evicted from) after its outcalls. The asset is carried as a type
/// ([`EthAsset`] or [`Erc20Asset`]), so a target cannot reach the wrong batcher, and only
/// [`AutomaticDeposits::due_scan_targets`] constructs one.
#[derive(Clone, Copy, Debug)]
pub struct ScanTarget<A> {
    account: Account,
    asset: A,
    address: DepositAddress,
    scan_count: u32,
}

impl<A: Copy + Into<Asset>> ScanTarget<A> {
    pub fn request(&self) -> DepositRequest {
        DepositRequest::new(self.account, self.asset.into())
    }

    pub fn account(&self) -> Account {
        self.account
    }

    pub fn asset(&self) -> Asset {
        self.asset.into()
    }

    pub fn address(&self) -> DepositAddress {
        self.address
    }

    pub fn scan_count(&self) -> u32 {
        self.scan_count
    }
}

impl ScanTarget<Erc20Asset> {
    pub fn token(&self) -> Address {
        self.asset.contract_address()
    }
}

/// A funded token awaiting sweeping at a [`DepositRequest`]'s deposit address.
#[derive(Clone, PartialEq, Debug)]
struct SweepEntry {
    /// The deposit address the funds sit at.
    address: DepositAddress,
    /// The block whose scan found the funds.
    last_scanned_block: BlockNumber,
    /// How many times the pair was scanned, including the finding scan.
    scan_count: u32,
    /// The balance read for the token at `last_scanned_block`.
    scanned_balance: Erc20Value,
    /// The sweep holding these funds, if one does. The entry stays queued while a sweep has it,
    /// rather than leaving on being taken: until that sweep settles, this is the only record of
    /// which balance sits at which address, and a failed sweep has to be able to say so.
    swept_by: Option<SweepId>,
}

impl SweepEntry {
    /// Whether a sweep could take these funds, i.e. no sweep already holds them.
    fn is_sweepable(&self) -> bool {
        self.swept_by.is_none()
    }
}

/// The watchlist value held against one [`DepositRequest`]: the deposit address derived for its
/// account, and how far the balance scan has got with the pair.
#[derive(Clone, PartialEq, Debug)]
pub struct ScanProgress {
    pub address: DepositAddress,
    /// Latest block number at which this pair's balance was scanned; None if never scanned.
    pub last_scanned_block: Option<BlockNumber>,
    /// How many times this pair has been scanned (indexes the backoff schedule).
    pub scan_count: u32,
}

impl From<DepositAddress> for ScanProgress {
    fn from(address: DepositAddress) -> Self {
        Self {
            address,
            last_scanned_block: None,
            scan_count: 0,
        }
    }
}

/// A queued deposit a sweep can move: the account it credits and the address its funds sit at.
/// The token is the key its batch is grouped under, so it is not repeated here.
#[derive(Clone, Copy, Debug)]
pub struct SweepTarget {
    account: Account,
    address: DepositAddress,
}

impl SweepTarget {
    pub fn account(&self) -> Account {
        self.account
    }

    pub fn address(&self) -> DepositAddress {
        self.address
    }
}

impl AsRef<Account> for SweepTarget {
    fn as_ref(&self) -> &Account {
        &self.account
    }
}

/// A [`SweepTarget`] and the EIP-7702 authorization the sweep must carry for it, `None` once its
/// address is already delegated to the sweeper contract the sweep calls.
#[derive(Clone, Debug)]
pub struct DelegatedSweepTarget {
    pub target: SweepTarget,
    pub authorization: Option<AuthorizationRequest>,
}

impl AsRef<Account> for DelegatedSweepTarget {
    fn as_ref(&self) -> &Account {
        self.target.as_ref()
    }
}

/// The targets of one sweep, and the sweeper contract their delegations were classified against.
///
/// The sweep may only call that contract: a target carrying no authorization was read as already
/// delegated to it, so a sweep calling anything else would reach code no read ever checked.
#[derive(Clone, Debug)]
pub struct DelegatedSweepBatch {
    pub delegate: Address,
    pub targets: Vec<DelegatedSweepTarget>,
}
