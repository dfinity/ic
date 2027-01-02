//! Pool trait for the upgrade permit authorization pool.

use ic_types::consensus::UpgradeAuthorizationShare;

/// Query interface for the upgrade permit authorization pool.
pub trait UpgradePermitAuthPool: Send + Sync {
    /// Return an iterator over all validated shares.
    fn get_validated_shares(&self) -> Box<dyn Iterator<Item = &UpgradeAuthorizationShare> + '_>;
    /// Return an iterator over all unvalidated shares.
    fn get_unvalidated_shares(&self) -> Box<dyn Iterator<Item = &UpgradeAuthorizationShare> + '_>;
}
