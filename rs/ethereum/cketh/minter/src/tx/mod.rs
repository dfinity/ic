#[cfg(test)]
mod tests;

mod eip_1559;
mod eip_7702;
mod finalized;
mod signed;
mod sweep;

pub use eip_1559::{
    Eip1559TransactionRequest, FinalizedEip1559Transaction, SignedEip1559TransactionRequest,
    SignedTransactionRequest, TransactionRequest,
};
pub use eip_7702::{
    Authorization, AuthorizationRequest, Eip7702TransactionRequest, SignedAuthorization,
    SignedEip7702TransactionRequest,
};
pub use finalized::Finalized;
pub use signed::{SignableTransaction, Signed, TransactionSignature, sign};
pub use sweep::{DelegatingSweep, SignedSweepTransaction, SweepTransaction};

use crate::{
    deposit_address::derive_public_key,
    eth_rpc::Hash,
    eth_rpc_client::{
        MIN_ATTACHED_CYCLES, MultiCallError, StrictMajorityByKey, ToReducedWithStrategy, rpc_client,
    },
    guard::TimerGuard,
    logs::{DEBUG, INFO},
    numeric::{GasAmount, Wei, WeiPerGas},
    runtime::CanisterRuntime,
    state::{TaskType, lazy_call_ecdsa_public_key_with_chain_code, mutate_state, read_state},
    time::TimeProvider,
};
use candid::Nat;
use ethnum::u256;
use evm_rpc_types::{BlockTag, FeeHistory};
use ic_canister_log::log;
use ic_ethereum_types::Address;
use ic_secp256k1::RecoveryId;
use minicbor::{Decode, Encode};
use rlp::RlpStream;
use serde_bytes::ByteBuf;

#[derive(Clone, Eq, PartialEq, Hash, Debug, Decode, Encode)]
#[cbor(transparent)]
pub struct AccessList(#[n(0)] pub Vec<AccessListItem>);

impl AccessList {
    pub fn new() -> Self {
        Self(Vec::new())
    }
}

impl Default for AccessList {
    fn default() -> Self {
        Self::new()
    }
}

impl rlp::Encodable for AccessList {
    fn rlp_append(&self, s: &mut RlpStream) {
        s.append_list(&self.0);
    }
}

#[derive(Clone, Eq, PartialEq, Hash, Debug, Decode, Encode)]
#[cbor(transparent)]
pub struct StorageKey(#[cbor(n(0), with = "minicbor::bytes")] pub [u8; 32]);

#[derive(Clone, Eq, PartialEq, Hash, Debug, Decode, Encode)]
pub struct AccessListItem {
    /// Accessed address
    #[n(0)]
    pub address: Address,
    /// Accessed storage keys
    #[n(1)]
    pub storage_keys: Vec<StorageKey>,
}

impl rlp::Encodable for AccessListItem {
    fn rlp_append(&self, s: &mut RlpStream) {
        const ACCESS_FIELD_COUNT: usize = 2;

        s.begin_list(ACCESS_FIELD_COUNT);
        s.append(&self.address.as_ref());
        s.begin_list(self.storage_keys.len());
        for storage_key in self.storage_keys.iter() {
            s.append(&storage_key.0.as_ref());
        }
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Resubmittable<T> {
    pub transaction: T,
    pub resubmission: ResubmissionStrategy,
}

impl<T> Resubmittable<T> {
    pub fn clone_resubmission_strategy<V>(&self, other: V) -> Resubmittable<V> {
        Resubmittable {
            transaction: other,
            resubmission: self.resubmission.clone(),
        }
    }
}

impl<T: SignableTransaction> Resubmittable<Signed<T>> {
    /// The same transaction at the price needed to resubmit it under `new_gas_fee`, or `None` if
    /// its current price is still enough.
    ///
    /// # Errors
    /// * [`ResubmitTransactionError::InsufficientTransactionFee`] if the new price exceeds the
    ///   transaction fee the resubmission strategy allows.
    pub fn resubmit(
        &self,
        new_gas_fee: GasFeeEstimate,
    ) -> Result<Option<T>, ResubmitTransactionError> {
        let transaction = self.transaction.transaction();
        let last_tx_price = transaction.transaction_price();
        let new_tx_price = last_tx_price
            .clone()
            .resubmit_transaction_price(new_gas_fee);
        if new_tx_price == last_tx_price {
            return Ok(None);
        }

        if new_tx_price.max_transaction_fee() > self.resubmission.allowed_max_transaction_fee() {
            return Err(ResubmitTransactionError::InsufficientTransactionFee {
                allowed_max_transaction_fee: self.resubmission.allowed_max_transaction_fee(),
                actual_max_transaction_fee: new_tx_price.max_transaction_fee(),
            });
        }
        let new_amount = match self.resubmission {
            ResubmissionStrategy::ReduceEthAmount { withdrawal_amount } => {
                withdrawal_amount.checked_sub(new_tx_price.max_transaction_fee())
                    .expect("BUG: withdrawal_amount covers new transaction fee because it was checked before")
            }
            ResubmissionStrategy::GuaranteeEthAmount { .. } => *transaction.amount(),
        };
        Ok(Some(
            transaction.with_price_and_amount(new_tx_price, new_amount),
        ))
    }
}

impl<T> AsRef<T> for Resubmittable<T> {
    fn as_ref(&self) -> &T {
        &self.transaction
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum ResubmissionStrategy {
    ReduceEthAmount { withdrawal_amount: Wei },
    GuaranteeEthAmount { allowed_max_transaction_fee: Wei },
}

impl ResubmissionStrategy {
    pub fn allowed_max_transaction_fee(&self) -> Wei {
        match self {
            ResubmissionStrategy::ReduceEthAmount { withdrawal_amount } => *withdrawal_amount,
            ResubmissionStrategy::GuaranteeEthAmount {
                allowed_max_transaction_fee,
            } => *allowed_max_transaction_fee,
        }
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum ResubmitTransactionError {
    InsufficientTransactionFee {
        allowed_max_transaction_fee: Wei,
        actual_max_transaction_fee: Wei,
    },
}

pub fn encode_u256<T: Into<u256>>(stream: &mut RlpStream, value: T) {
    let value = value.into();
    let leading_empty_bytes: usize = value.leading_zeros() as usize / 8;
    stream.append(&value.to_be_bytes()[leading_empty_bytes..].as_ref());
}

/// Sign `digest` with the minter's ECDSA key under `derivation_path`, resolving the signature's
/// parity bit against the key that made it.
pub(crate) async fn sign_digest<R: CanisterRuntime>(
    digest: &Hash,
    derivation_path: &[ByteBuf],
    runtime: &R,
) -> Result<TransactionSignature, String> {
    let key_name = read_state(|s| s.ecdsa_key_name.clone());
    let signature = runtime
        .sign_with_ecdsa(
            key_name,
            derivation_path.iter().map(|path| path.to_vec()).collect(),
            digest.0,
        )
        .await
        .map_err(|e| format!("failed to sign digest: {e}"))?;
    let recid = compute_recovery_id(digest, &signature, derivation_path, runtime).await;
    if recid.is_x_reduced() {
        return Err("BUG: affine x-coordinate of r is reduced which is so unlikely to happen that it's probably a bug".to_string());
    }
    let (r_bytes, s_bytes) = split_in_two(signature);
    Ok(TransactionSignature {
        signature_y_parity: recid.is_y_odd(),
        r: u256::from_be_bytes(r_bytes),
        s: u256::from_be_bytes(s_bytes),
    })
}

/// The parity bit of a signature made under `derivation_path`.
///
/// Recovery only succeeds against the public key that produced the signature, so the master key is
/// derived along the same path first.
async fn compute_recovery_id<R: CanisterRuntime>(
    digest: &Hash,
    signature: &[u8],
    derivation_path: &[ByteBuf],
    runtime: &R,
) -> RecoveryId {
    let (master_public_key, chain_code) = lazy_call_ecdsa_public_key_with_chain_code(runtime).await;
    let ecdsa_public_key = derive_public_key(&master_public_key, &chain_code, derivation_path);
    debug_assert!(
        ecdsa_public_key.verify_signature_prehashed(&digest.0, signature),
        "failed to verify signature prehashed, digest: {:?}, signature: {:?}, public_key: {:?}",
        hex::encode(digest.0),
        hex::encode(signature),
        hex::encode(ecdsa_public_key.serialize_sec1(true)),
    );
    ecdsa_public_key
        .try_recovery_from_digest(&digest.0, signature)
        .unwrap_or_else(|e| {
            panic!(
                "BUG: failed to recover public key {:?} from digest {:?} and signature {:?}: {:?}",
                hex::encode(ecdsa_public_key.serialize_sec1(true)),
                hex::encode(digest.0),
                hex::encode(signature),
                e
            )
        })
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct GasFeeEstimate {
    pub base_fee_per_gas: WeiPerGas,
    pub max_priority_fee_per_gas: WeiPerGas,
}

impl GasFeeEstimate {
    pub fn checked_estimate_max_fee_per_gas(&self) -> Option<WeiPerGas> {
        self.base_fee_per_gas
            .checked_mul(2_u8)
            .and_then(|base_fee_estimate| {
                base_fee_estimate.checked_add(self.max_priority_fee_per_gas)
            })
    }

    pub fn estimate_max_fee_per_gas(&self) -> WeiPerGas {
        self.checked_estimate_max_fee_per_gas()
            .unwrap_or(WeiPerGas::MAX)
    }

    pub fn to_price(self, gas_limit: GasAmount) -> TransactionPrice {
        TransactionPrice {
            gas_limit,
            max_fee_per_gas: self.estimate_max_fee_per_gas(),
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
        }
    }

    pub fn min_max_fee_per_gas(&self) -> WeiPerGas {
        self.base_fee_per_gas
            .checked_add(self.max_priority_fee_per_gas)
            .unwrap_or(WeiPerGas::MAX)
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct TransactionPrice {
    pub gas_limit: GasAmount,
    pub max_fee_per_gas: WeiPerGas,
    pub max_priority_fee_per_gas: WeiPerGas,
}

impl TransactionPrice {
    pub fn max_transaction_fee(&self) -> Wei {
        self.max_fee_per_gas
            .transaction_cost(self.gas_limit)
            .unwrap_or(Wei::MAX)
    }

    /// Estimate the transaction price to resubmit a transaction with the new gas fee.
    ///
    /// If the current transaction price is still actual, then the return price will be the same.
    /// Otherwise, the new `max_priority_fee_per_gas` will be at least 10% higher than the current one to ensure that
    /// the transaction can be resubmitted (See [Retrying an EIP 1559 transaction](https://docs.alchemy.com/docs/retrying-an-eip-1559-transaction)).
    /// The current `max_fee_per_gas` will be kept as long as it is enough to cover the new `max_priority_fee_per_gas + base_fee_per_gas_next_block`.
    pub fn resubmit_transaction_price(self, new_gas_fee: GasFeeEstimate) -> Self {
        let plus_10_percent = |amount: WeiPerGas| {
            amount
                .checked_add(
                    amount
                        .checked_div_ceil(10_u8)
                        .expect("BUG: must be Some() because divisor is non-zero"),
                )
                .unwrap_or(WeiPerGas::MAX)
        };

        if self.max_fee_per_gas >= new_gas_fee.min_max_fee_per_gas()
            && self.max_priority_fee_per_gas >= new_gas_fee.max_priority_fee_per_gas
        {
            self
        } else {
            // At this point the transaction price needs to be updated
            // which involves a minimum increase of 10% in the max_priority_fee_per_gas.
            // We also need to ensure that the new max_fee_per_gas covers the new max_priority_fee_per_gas,
            // but it would be counter-productive to increase it further than the minimum required.
            // The reason is that any increase in the max_fee_per_gas may render the corresponding transaction
            // not resubmittable due to the user not having enough funds to cover the new transaction price,
            // which could potentially block the minter further. In other words, having a stuck transaction with a higher
            // max_priority_fee_per_gas, is better than having a stuck transaction with a lower max_priority_fee_per_gas,
            // since the first one will go through sooner than the second one when the transaction prices decrease.
            // In case of steep increasing transaction fees, several resubmissions each involving costly operations
            // (various HTTPs outcalls, tECDSA signatures, etc.) might be required, which potentially could be avoided,
            // if one were to increase the max_fee_per_gas more than the minimum required. However,
            // this seems less important than getting the minter unstuck as soon as possible.
            let updated_max_priority_fee_per_gas = plus_10_percent(self.max_priority_fee_per_gas)
                .max(new_gas_fee.max_priority_fee_per_gas);
            let new_gas_fee = GasFeeEstimate {
                max_priority_fee_per_gas: updated_max_priority_fee_per_gas,
                ..new_gas_fee
            };
            let new_max_fee_per_gas = new_gas_fee.min_max_fee_per_gas().max(self.max_fee_per_gas);
            TransactionPrice {
                gas_limit: self.gas_limit,
                max_fee_per_gas: new_max_fee_per_gas,
                max_priority_fee_per_gas: updated_max_priority_fee_per_gas,
            }
        }
    }
}

pub async fn lazy_refresh_gas_fee_estimate<T: TimeProvider>(
    time_provider: &T,
) -> Option<GasFeeEstimate> {
    const MAX_AGE_NS: u64 = 60_000_000_000_u64; //60 seconds

    async fn do_refresh<T: TimeProvider>(time_provider: &T) -> Option<GasFeeEstimate> {
        let _guard = match TimerGuard::new(TaskType::RefreshGasFeeEstimate) {
            Ok(guard) => guard,
            Err(e) => {
                log!(
                    DEBUG,
                    "[refresh_gas_fee_estimate]: Failed retrieving guard: {e:?}",
                );
                return None;
            }
        };

        let fee_history = match eth_fee_history().await {
            Ok(fee_history) => fee_history,
            Err(e) => {
                log!(
                    INFO,
                    "[refresh_gas_fee_estimate]: Failed retrieving fee history: {e:?}",
                );
                return None;
            }
        };

        let gas_fee_estimate = match estimate_transaction_fee(&fee_history) {
            Ok(estimate) => {
                mutate_state(|s| {
                    s.last_transaction_price_estimate =
                        Some((time_provider.time(), estimate.clone()));
                });
                estimate
            }
            Err(e) => {
                log!(
                    INFO,
                    "[refresh_gas_fee_estimate]: Failed estimating gas fee: {e:?}",
                );
                return None;
            }
        };
        log!(
            INFO,
            "[refresh_gas_fee_estimate]: Estimated transaction fee: {:?}",
            gas_fee_estimate,
        );
        Some(gas_fee_estimate)
    }

    async fn eth_fee_history() -> Result<FeeHistory, MultiCallError<FeeHistory>> {
        read_state(rpc_client)
            .fee_history((5_u8, BlockTag::Latest))
            .with_reward_percentiles(vec![PRIORITY_FEE_REWARD_PERCENTILE])
            .with_cycles(MIN_ATTACHED_CYCLES)
            .try_send()
            .await
            .reduce_with_strategy(StrictMajorityByKey::new(|fee_history: &FeeHistory| {
                Nat::from(fee_history.oldest_block.clone())
            }))
    }

    let now_ns = time_provider.time();
    match read_state(|s| s.last_transaction_price_estimate.clone()) {
        Some((last_estimate_timestamp_ns, estimate))
            if now_ns < last_estimate_timestamp_ns.saturating_add(MAX_AGE_NS) =>
        {
            Some(estimate)
        }
        _ => do_refresh(time_provider).await,
    }
}
#[derive(Eq, PartialEq, Debug)]
pub enum TransactionFeeEstimationError {
    InvalidFeeHistory(String),
    Overflow(String),
}

/// Percentile of the priority fees paid in each block that the fee history reports.
///
/// The median transaction's priority fee follows the market when tips rise. Lower percentiles
/// read about zero almost all the time on mainnet, because many transactions tip nothing
/// (e.g. builders' own transactions), so they would leave the priority fee at its minimum even
/// while the market moves.
const PRIORITY_FEE_REWARD_PERCENTILE: u8 = 50;

/// Minimum max priority fee per gas of a transaction sent by the minter.
///
/// Transactions are sent in strict nonce order, so a transaction that is never included blocks
/// all later ones. The minimum keeps the priority fee positive when the fee history reports
/// zero. It is at or above the median priority fee of most mainnet blocks, so it rarely raises
/// the priority fee above what the market pays.
const MIN_MAX_PRIORITY_FEE_PER_GAS: WeiPerGas = WeiPerGas::new(100_000_000); // 0.1 gwei

/// Estimate the transaction fee based on the fee history.
///
/// From the fee history, the current base fee per gas and the max priority fee per gas are determined.
/// The max priority fee per gas is the median over the last blocks of the
/// [`PRIORITY_FEE_REWARD_PERCENTILE`] priority fees, but at least [`MIN_MAX_PRIORITY_FEE_PER_GAS`].
/// Then, the max fee per gas is computed as `2 * base_fee_per_gas + max_priority_fee_per_gas` to ensure that
/// the estimate remains valid for the next few blocks, see `<https://www.blocknative.com/blog/eip-1559-fees>`.
pub fn estimate_transaction_fee(
    fee_history: &FeeHistory,
) -> Result<GasFeeEstimate, TransactionFeeEstimationError> {
    let base_fee_per_gas_next_block = fee_history
        .base_fee_per_gas
        .last()
        .ok_or(TransactionFeeEstimationError::InvalidFeeHistory(
            "base_fee_per_gas should not be empty to be able to evaluate transaction price"
                .to_string(),
        ))?
        .clone();
    let max_priority_fee_per_gas = {
        let mut rewards: Vec<WeiPerGas> = fee_history
            .reward
            .iter()
            .flatten()
            .map(|nat| WeiPerGas::from(nat.clone()))
            .collect();
        let historic_max_priority_fee_per_gas =
            *median(&mut rewards).ok_or(TransactionFeeEstimationError::InvalidFeeHistory(
                "should be non-empty with rewards of the last 5 blocks".to_string(),
            ))?;
        historic_max_priority_fee_per_gas.max(MIN_MAX_PRIORITY_FEE_PER_GAS)
    };
    let gas_fee_estimate = GasFeeEstimate {
        base_fee_per_gas: base_fee_per_gas_next_block.into(),
        max_priority_fee_per_gas,
    };
    if gas_fee_estimate
        .checked_estimate_max_fee_per_gas()
        .is_none()
    {
        return Err(TransactionFeeEstimationError::Overflow(
            "max_fee_per_gas overflowed".to_string(),
        ));
    }
    Ok(gas_fee_estimate)
}

fn median<T: Ord>(values: &mut [T]) -> Option<&T> {
    if values.is_empty() {
        return None;
    }
    let (_, item, _) = values.select_nth_unstable(values.len() / 2);
    Some(item)
}

fn split_in_two(array: [u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut r = [0_u8; 32];
    let mut s = [0_u8; 32];
    r.copy_from_slice(&array[..32]);
    s.copy_from_slice(&array[32..]);
    (r, s)
}
