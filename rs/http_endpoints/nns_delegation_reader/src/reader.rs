use ic_crypto_tree_hash::{
    FilterBuilder, LabeledTree, LookupLowerBoundStatus, Path, lookup_lower_bound,
    sparse_labeled_tree_from_paths,
};
use ic_logger::{ReplicaLogger, warn};
use ic_types::{
    CanisterId, SubnetId,
    messages::{
        Blob, Certificate, CertificateDelegation, CertificateDelegationFormat,
        CertificateDelegationMetadata,
    },
};
use serde::ser::Serialize;
use std::{fmt, sync::Arc};
use tokio::sync::watch;

use crate::validation::{
    CanisterRangesCheck, DelegationValidationError, DelegationVerificationError,
    StateForDelegationVerification, is_tree_consistent_with,
};

/// Which canister ranges an NNS delegation is served with. Each variant determines what is
/// verified against the certified state.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum CanisterRangesFilter {
    /// For requests targeting a canister. Serve only the "flat ranges" leaf.
    /// Verified: the leaf covers the canister ID iff the state assigns it to the subnet.
    CanisterFlat(CanisterId),
    /// For requests targeting a canister. Serve only the "tree ranges" leaf which covers the
    /// canister.
    /// Verified: that leaf covers the canister ID iff the state assigns it to the subnet.
    CanisterTree(CanisterId),
    /// For requests targeting a subnet, on legacy endpoints which have always served the
    /// "flat ranges" leaf. Serve only that leaf.
    /// Verified: nothing.
    SubnetFlat,
    /// For requests targeting a subnet. Serve no canister ranges.
    /// Verified: nothing
    SubnetPruned,
}

impl CanisterRangesFilter {
    /// The check which the delegation must pass to be served with these canister ranges.
    fn check(self) -> CanisterRangesCheck {
        match self {
            Self::CanisterFlat(canister_id) => CanisterRangesCheck::CanisterInFlat(canister_id),
            Self::CanisterTree(canister_id) => CanisterRangesCheck::CanisterInTree(canister_id),
            Self::SubnetFlat | Self::SubnetPruned => CanisterRangesCheck::NoCheck,
        }
    }

    /// The format of a delegation served with these canister ranges.
    fn format(self) -> CertificateDelegationFormat {
        match self {
            Self::CanisterFlat(_) | Self::SubnetFlat => CertificateDelegationFormat::Flat,
            Self::CanisterTree(_) => CertificateDelegationFormat::Tree,
            Self::SubnetPruned => CertificateDelegationFormat::Pruned,
        }
    }
}

#[derive(Clone)]
/// Wrapper around [`tokio::sync::watch::Receiver`] with some utility methods.
// TODO(CON-1487): Consider caching the delegations per canister range.
pub struct NNSDelegationReader {
    receiver: watch::Receiver<Option<Arc<NNSDelegationBuilder>>>,
}

impl NNSDelegationReader {
    pub fn new(receiver: watch::Receiver<Option<Arc<NNSDelegationBuilder>>>) -> Self {
        Self { receiver }
    }

    /// Returns a snapshot of the most recent NNS delegation known to the replica, which will
    /// be served with `canister_ranges_filter`.
    /// Consecutive calls might return different delegations.
    pub fn snapshot(&self, canister_ranges_filter: CanisterRangesFilter) -> NNSDelegationSnapshot {
        NNSDelegationSnapshot(
            self.receiver
                .borrow()
                .clone()
                .map(|builder| (builder, canister_ranges_filter)),
        )
    }

    pub async fn wait_until_updated(&mut self) -> Result<(), watch::error::RecvError> {
        self.receiver.changed().await
    }
}

/// An immutable snapshot of the NNS delegation to serve, together with the
/// [`CanisterRangesFilter`] it will be served with, which also determines what is verified
/// before serving it.
///
/// It holds no delegation on the NNS subnet.
#[derive(Clone, Debug)]
pub struct NNSDelegationSnapshot(Option<(Arc<NNSDelegationBuilder>, CanisterRangesFilter)>);

impl NNSDelegationSnapshot {
    /// A snapshot holding no delegation, e.g. on the NNS subnet.
    pub fn none() -> Self {
        Self(None)
    }

    /// Verifies the delegation, if any, against the given replicated state and, only if it is
    /// consistent, builds and returns it (see [`NNSDelegationBuilder::build_verified`]), together
    /// with the metadata describing its format.
    /// Returns `Ok(None)` when the snapshot holds no delegation.
    pub fn get_delegation_with_metadata(
        &self,
        state: &dyn StateForDelegationVerification,
    ) -> Result<
        Option<(CertificateDelegation, CertificateDelegationMetadata)>,
        DelegationVerificationError,
    > {
        let (builder, canister_ranges_filter) = match &self.0 {
            Some((builder, canister_ranges_filter)) => (builder, *canister_ranges_filter),
            None => return Ok(None),
        };

        let delegation = builder.build_verified(canister_ranges_filter, state)?;

        let metadata = CertificateDelegationMetadata {
            format: canister_ranges_filter.format(),
        };

        Ok(Some((delegation, metadata)))
    }

    /// Same as `[Self::get_delegation_with_metadata]`, but just returns the delegation.
    pub fn get_delegation(
        &self,
        state: &dyn StateForDelegationVerification,
    ) -> Result<Option<CertificateDelegation>, DelegationVerificationError> {
        self.get_delegation_with_metadata(state)
            .map(|opt| opt.map(|(delegation, _metadata)| delegation))
    }
}

#[derive(Clone, Debug)]
pub struct NNSDelegationBuilder {
    builder: NNSDelegationBuilderInner,
    precomputed_delegation_with_flat_canister_ranges: CertificateDelegation,
    precomputed_delegation_without_canister_ranges: CertificateDelegation,
}

impl NNSDelegationBuilder {
    pub fn try_new(
        raw_certificate: Blob,
        subnet_id: SubnetId,
        logger: ReplicaLogger,
    ) -> Result<Self, String> {
        let full_certificate: Certificate = serde_cbor_2::from_slice(&raw_certificate)
            .map_err(|err| format!("Failed to parse delegation certificate: {err}"))?;

        let full_labeled_tree = LabeledTree::try_from(full_certificate.tree.clone())
            .map_err(|err| format!("Invalid hash tree in the delegation certificate: {err:?}"))?;

        Ok(Self::new(
            full_certificate,
            full_labeled_tree,
            raw_certificate,
            subnet_id,
            logger,
        ))
    }

    pub fn new(
        full_certificate: Certificate,
        full_labeled_tree: LabeledTree<Vec<u8>>,
        raw_certificate: Blob,
        subnet_id: SubnetId,
        logger: ReplicaLogger,
    ) -> Self {
        let builder = NNSDelegationBuilderInner::new(
            full_certificate,
            full_labeled_tree,
            raw_certificate,
            subnet_id,
            logger,
        );
        let precomputed_delegation_without_canister_ranges =
            builder.build_uncached_or_original(CanisterRangesFilter::SubnetPruned);
        let precomputed_delegation_with_flat_canister_ranges =
            builder.build_uncached_or_original(CanisterRangesFilter::SubnetFlat);

        Self {
            builder,
            precomputed_delegation_with_flat_canister_ranges,
            precomputed_delegation_without_canister_ranges,
        }
    }

    /// Verifies that the delegation is consistent with the given replicated state, as far as
    /// `canister_ranges_filter` requires (see [`CanisterRangesFilter`]), and, only if it is,
    /// builds it with the canister ranges selected by `canister_ranges_filter` and returns it.
    pub fn build_verified(
        &self,
        canister_ranges_filter: CanisterRangesFilter,
        state: &dyn StateForDelegationVerification,
    ) -> Result<CertificateDelegation, DelegationVerificationError> {
        match self.is_consistent_with(canister_ranges_filter.check(), state) {
            Ok(true) => Ok(self.build_unverified(canister_ranges_filter)),
            Ok(false) => Err(DelegationVerificationError::Inconsistent),
            Err(err) => Err(DelegationVerificationError::Validation(err)),
        }
    }

    /// Checks whether the delegation is consistent with the given replicated state.
    pub fn is_consistent_with(
        &self,
        ranges_check: CanisterRangesCheck,
        state: &dyn StateForDelegationVerification,
    ) -> Result<bool, DelegationValidationError> {
        is_tree_consistent_with(
            &self.builder.full_labeled_tree,
            self.builder.subnet_id,
            state,
            ranges_check,
        )
    }

    /// Builds an NNS delegation with the given canister ranges filter, WITHOUT checking
    /// that the delegation is consistent with any replicated state. When serving the
    /// delegation alongside a certificate, prefer [`Self::build_verified`], which only
    /// returns the delegation after verifying it against the certified state which the
    /// certificate is built from.
    ///
    /// If for some reasons the delegation cannot be built, it returns the full delegation
    /// as received from the NNS. This means the returned delegation might contain
    /// both formats of the canister ranges.
    fn build_unverified(
        &self,
        canister_ranges_filter: CanisterRangesFilter,
    ) -> CertificateDelegation {
        match canister_ranges_filter {
            CanisterRangesFilter::CanisterFlat(_) | CanisterRangesFilter::SubnetFlat => self
                .precomputed_delegation_with_flat_canister_ranges
                .clone(),
            CanisterRangesFilter::SubnetPruned => {
                self.precomputed_delegation_without_canister_ranges.clone()
            }
            CanisterRangesFilter::CanisterTree(_canister_id) => self
                .builder
                .build_uncached_or_original(canister_ranges_filter),
        }
    }

    /// The size, in bytes, of the certificate as received from the NNS, which contains
    /// the canister ranges in both locations.
    pub fn original_certificate_size_bytes(&self) -> usize {
        self.builder.original_delegation.certificate.len()
    }

    /// The size, in bytes, of the certificate with the canister ranges in the
    /// `/subnet/<subnet_id>/canister_ranges` leaf only.
    pub fn flat_certificate_size_bytes(&self) -> usize {
        self.precomputed_delegation_with_flat_canister_ranges
            .certificate
            .len()
    }

    /// The size, in bytes, of the certificate with the canister ranges pruned out.
    pub fn pruned_certificate_size_bytes(&self) -> usize {
        self.precomputed_delegation_without_canister_ranges
            .certificate
            .len()
    }
}

#[derive(Clone)]
struct NNSDelegationBuilderInner {
    full_certificate: Certificate,
    full_labeled_tree: LabeledTree<Vec<u8>>,
    full_filter_builder: FilterBuilder,
    subnet_id: SubnetId,
    original_delegation: CertificateDelegation,
    logger: ReplicaLogger,
}

/// Manual implementation because [`ReplicaLogger`] does not implement [`fmt::Debug`].
impl fmt::Debug for NNSDelegationBuilderInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NNSDelegationBuilderInner")
            .field("full_certificate", &self.full_certificate)
            .field("full_labeled_tree", &self.full_labeled_tree)
            .field("full_filter_builder", &self.full_filter_builder)
            .field("subnet_id", &self.subnet_id)
            .field("original_delegation", &self.original_delegation)
            .finish_non_exhaustive()
    }
}

impl NNSDelegationBuilderInner {
    fn new(
        full_certificate: Certificate,
        full_labeled_tree: LabeledTree<Vec<u8>>,
        raw_certificate: Blob,
        subnet_id: SubnetId,
        logger: ReplicaLogger,
    ) -> Self {
        Self {
            full_filter_builder: full_certificate.tree.filter_builder(),
            full_certificate,
            full_labeled_tree,
            subnet_id,
            original_delegation: CertificateDelegation {
                subnet_id: Blob(subnet_id.get().to_vec()),
                certificate: raw_certificate,
            },
            logger,
        }
    }

    /// Builds the delegation from scratch instead of consulting the precomputed delegations.
    fn build_uncached_or_original(&self, filter: CanisterRangesFilter) -> CertificateDelegation {
        match self.try_build(filter) {
            Ok(delegation) => delegation,
            Err(err) => {
                warn!(
                    every_n_seconds => 30,
                    self.logger,
                    "Failed to build an NNS delegation with filter {filter:?}: {err}. \
                    Returning the original delegation."
                );
                if cfg!(debug_assertions) {
                    panic!("Failed to build an NNS delegation with filter {filter:?}: {err}");
                }
                self.original_delegation.clone()
            }
        }
    }

    fn try_build(&self, filter: CanisterRangesFilter) -> Result<CertificateDelegation, String> {
        // Always include `/subnet/<subnet_id>/public_key`, `/time`, and
        // `/subnet/<subnet_id>/type` paths.
        let mut paths = vec![
            Path::new(vec![
                b"subnet".into(),
                self.subnet_id.get().into(),
                b"public_key".into(),
            ]),
            Path::new(vec![b"time".into()]),
            Path::new(vec![
                b"subnet".into(),
                self.subnet_id.get().into(),
                b"type".into(),
            ]),
        ];

        match filter {
            // Don't include any extra paths.
            CanisterRangesFilter::SubnetPruned => {}
            // Additionally include `/subnet/<subnet_id>/canister_ranges`
            CanisterRangesFilter::CanisterFlat(_) | CanisterRangesFilter::SubnetFlat => {
                paths.push(Path::new(vec![
                    b"subnet".into(),
                    self.subnet_id.get().into(),
                    b"canister_ranges".into(),
                ]));
            }
            // Additionally include `/canister_ranges/<subnet_id>/<canister_id_lower_bound>`
            CanisterRangesFilter::CanisterTree(canister_id) => {
                match lookup_lower_bound(
                    &self.full_labeled_tree,
                    &[b"canister_ranges".as_ref(), &self.subnet_id.get().to_vec()],
                    &canister_id.get().to_vec(),
                ) {
                    LookupLowerBoundStatus::Found(label, _labeled_subtree) => {
                        // Note: This only means that the given canister id *might* be covered by
                        // the ranges in the found leaf. For performance reasons, we don't
                        // deserialize the subtree to check if the canister id is actually covered.
                        // It could happen that the NNS delegation is old and has an old view of
                        // the routing table and not have the canister id assigned to the subnet.
                        paths.push(Path::new(vec![
                            b"canister_ranges".into(),
                            self.subnet_id.get().into(),
                            label.clone(),
                        ]));
                    }
                    LookupLowerBoundStatus::LabelNotFound => {
                        // The canister id is not assigned to the subnet according to the NNS delegation.
                        // This could mean that the routing table has changed but we haven't refreshed the
                        // NNS delegation just yet.
                        // In that case, we return the delegation without canister ranges.
                    }
                    LookupLowerBoundStatus::PrefixNotFound => {
                        return Err(format!(
                            "Path `/canister_ranges/{}` not found",
                            self.subnet_id,
                        ));
                    }
                };
            }
        }

        let tree = sparse_labeled_tree_from_paths(&paths).map_err(|err| {
            format!("Failed to build labeled tree from paths ({paths:?}): {err:?}")
        })?;

        let filtered_tree = self
            .full_filter_builder
            .filtered(&tree)
            .map_err(|err| format!("Failed to filter tree: {err:?}"))?;

        let certificate = Certificate {
            tree: filtered_tree,
            signature: self.full_certificate.signature.clone(),
            delegation: self.full_certificate.delegation.clone(),
        };

        Ok(CertificateDelegation {
            subnet_id: Blob(self.subnet_id.get().to_vec()),
            certificate: Blob(
                into_cbor(&certificate)
                    .map_err(|err| format!("Failed to serialize certificate to cbor: {err}"))?,
            ),
        })
    }
}

fn into_cbor(certificate: &Certificate) -> Result<Vec<u8>, String> {
    let mut serializer = serde_cbor_2::Serializer::new(Vec::new());
    serializer
        .self_describe()
        .map_err(|err| format!("Could not write magic tag: {err}"))?;
    certificate
        .serialize(&mut serializer)
        .map_err(|err| format!("Failed to serialize the object: {err}"))?;
    Ok(serializer.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::validation::tests::MockState;
    use assert_matches::assert_matches;
    use ic_certification::verify_delegation_certificate;
    use ic_crypto_tree_hash::lookup_path;
    use ic_logger::no_op_logger;
    use ic_nns_delegation_reader_test_utils::create_fake_certificate_delegation;
    use ic_registry_routing_table::CanisterIdRange;
    use ic_test_utilities_types::ids::SUBNET_0;
    use rstest::rstest;

    fn path_exists(delegation: &CertificateDelegation, path: &[&[u8]]) -> bool {
        let parsed_delegation: Certificate =
            serde_cbor_2::from_slice(&delegation.certificate).unwrap();

        let labeled_tree = LabeledTree::try_from(parsed_delegation.tree.clone()).unwrap();
        lookup_path(&labeled_tree, path).is_some()
    }

    fn create_builder(delegation: CertificateDelegation) -> NNSDelegationBuilder {
        NNSDelegationBuilder::try_new(delegation.certificate, SUBNET_0, no_op_logger()).unwrap()
    }

    #[test]
    fn no_ranges_test() {
        let (full_delegation, root_public_key) = create_fake_certificate_delegation(
            &vec![
                (CanisterId::from(0), CanisterId::from(10)),
                (CanisterId::from(100), CanisterId::from(200)),
            ],
            SUBNET_0,
        );
        let builder = create_builder(full_delegation);

        let delegation = builder.build_unverified(CanisterRangesFilter::SubnetPruned);

        assert!(
            !path_exists(&delegation, &[b"canister_ranges"]),
            "New canister ranges should have been purged"
        );
        assert!(
            !path_exists(
                &delegation,
                &[b"subnet", SUBNET_0.get().as_ref(), b"canister_ranges"],
            ),
            "Old canister ranges should have been purged"
        );
        verify_delegation_certificate(
            &delegation.certificate,
            &SUBNET_0,
            &root_public_key,
            None,
            /*use_signature_cache=*/ false,
        )
        .expect("The delegation should still be verifiable");
    }

    #[test]
    fn flat_ranges_test() {
        let (full_delegation, root_public_key) = create_fake_certificate_delegation(
            &vec![
                (CanisterId::from(0), CanisterId::from(10)),
                (CanisterId::from(100), CanisterId::from(200)),
            ],
            SUBNET_0,
        );
        let builder = create_builder(full_delegation);

        let delegation = builder.build_unverified(CanisterRangesFilter::SubnetFlat);

        assert!(
            !path_exists(&delegation, &[b"canister_ranges"]),
            "New canister ranges should have been purged"
        );
        assert!(
            path_exists(
                &delegation,
                &[b"subnet", SUBNET_0.get().as_ref(), b"canister_ranges"],
            ),
            "Old canister ranges should NOT have been purged"
        );
        verify_delegation_certificate(
            &delegation.certificate,
            &SUBNET_0,
            &root_public_key,
            Some(&CanisterId::from(150)),
            /*use_signature_cache=*/ false,
        )
        .expect("The delegation should still be verifiable");
    }

    #[test]
    fn tree_ranges_test() {
        let (full_delegation, root_public_key) = create_fake_certificate_delegation(
            &vec![
                (CanisterId::from(0), CanisterId::from(10)),
                (CanisterId::from(11), CanisterId::from(20)),
                (CanisterId::from(21), CanisterId::from(30)),
                (CanisterId::from(31), CanisterId::from(31)),
                (CanisterId::from(41), CanisterId::from(41)),
                (CanisterId::from(100), CanisterId::from(200)),
            ],
            SUBNET_0,
        );
        let builder = create_builder(full_delegation);

        let delegation =
            builder.build_unverified(CanisterRangesFilter::CanisterTree(CanisterId::from(150)));

        assert!(
            path_exists(&delegation, &[b"canister_ranges"]),
            "New canister ranges should NOT have been purged"
        );
        assert!(
            !path_exists(
                &delegation,
                &[b"subnet", SUBNET_0.get().as_ref(), b"canister_ranges"],
            ),
            "Old canister ranges should have been purged"
        );
        verify_delegation_certificate(
            &delegation.certificate,
            &SUBNET_0,
            &root_public_key,
            Some(&CanisterId::from(150)),
            /*use_signature_cache=*/ false,
        )
        .expect(
            "Should succeed because 150 is within the range [100, 200] which \
            should not have been pruned",
        );
        verify_delegation_certificate(
            &delegation.certificate,
            &SUBNET_0,
            &root_public_key,
            Some(&CanisterId::from(5)),
            /*use_signature_cache=*/ false,
        )
        .expect_err("Should fail because the range [0, 10] should have been pruned from the tree");
    }

    #[test]
    fn canister_out_of_range_test() {
        let (full_delegation, root_public_key) = create_fake_certificate_delegation(
            &vec![
                (CanisterId::from(1), CanisterId::from(10)),
                (CanisterId::from(11), CanisterId::from(20)),
                (CanisterId::from(21), CanisterId::from(30)),
                (CanisterId::from(31), CanisterId::from(31)),
                (CanisterId::from(41), CanisterId::from(41)),
                (CanisterId::from(100), CanisterId::from(200)),
            ],
            SUBNET_0,
        );
        let builder = create_builder(full_delegation);

        let delegation =
            builder.build_unverified(CanisterRangesFilter::CanisterTree(CanisterId::from(0)));

        assert!(
            !path_exists(&delegation, &[b"canister_ranges"]),
            "New canister ranges should have been purged because no leaf contains the \
            specified canister id"
        );
        assert!(
            !path_exists(
                &delegation,
                &[b"subnet", SUBNET_0.get().as_ref(), b"canister_ranges"],
            ),
            "Old canister ranges should have been purged"
        );
        verify_delegation_certificate(
            &delegation.certificate,
            &SUBNET_0,
            &root_public_key,
            None,
            /*use_signature_cache=*/ false,
        )
        .expect("The delegation should still be verifiable");
    }

    /// The canister ranges the consistency check fixture's delegation certifies.
    const RANGES: &[(u64, u64)] = &[(0, 10), (100, 200)];

    /// A state assigning `ranges` and, if given, `subnet_public_key` to `SUBNET_0`.
    fn state_with(ranges: &[(u64, u64)], subnet_public_key: Option<&[u8]>) -> MockState {
        let ranges: Vec<_> = ranges
            .iter()
            .map(|(start, end)| CanisterIdRange {
                start: CanisterId::from(*start),
                end: CanisterId::from(*end),
            })
            .collect();
        MockState::new(SUBNET_0, &ranges, subnet_public_key)
    }

    /// Creates a builder holding a fake delegation for `SUBNET_0` certifying [`RANGES`],
    /// and returns it together with the public key certified in the delegation.
    fn create_consistency_check_fixture() -> (NNSDelegationBuilder, Vec<u8>) {
        let (full_delegation, _root_public_key) = create_fake_certificate_delegation(
            &RANGES
                .iter()
                .map(|(start, end)| (CanisterId::from(*start), CanisterId::from(*end)))
                .collect(),
            SUBNET_0,
        );
        let builder = create_builder(full_delegation);
        // Extract the public key certified in the delegation so that the consistency
        // check on it can succeed.
        let certified_public_key = match lookup_path(
            &builder.builder.full_labeled_tree,
            &[b"subnet", SUBNET_0.get().as_ref(), b"public_key"],
        ) {
            Some(LabeledTree::Leaf(public_key)) => public_key.clone(),
            _ => panic!("The fake delegation should certify a public key"),
        };

        (builder, certified_public_key)
    }

    #[test]
    fn matching_delegation_is_consistent_with_state() {
        let (builder, public_key) = create_consistency_check_fixture();

        assert_matches!(
            builder.is_consistent_with(
                CanisterRangesCheck::AllSubnetRanges,
                &state_with(RANGES, Some(&public_key)),
            ),
            Ok(true)
        );
    }

    #[test]
    fn delegation_with_mismatching_public_key_is_inconsistent_with_state() {
        let (builder, _public_key) = create_consistency_check_fixture();

        let different_public_key = vec![9, 9, 9];
        assert_matches!(
            builder.is_consistent_with(
                CanisterRangesCheck::AllSubnetRanges,
                &state_with(RANGES, Some(&different_public_key)),
            ),
            Ok(false)
        );
    }

    #[test]
    fn delegation_with_mismatching_ranges_is_inconsistent_with_state() {
        let (builder, public_key) = create_consistency_check_fixture();

        assert_matches!(
            builder.is_consistent_with(
                CanisterRangesCheck::AllSubnetRanges,
                // The state assigns an extra range to the subnet which is not certified
                // in the delegation.
                &state_with(&[(0, 10), (100, 200), (300, 400)], Some(&public_key)),
            ),
            Ok(false)
        );
    }

    #[test]
    fn unknown_subnet_is_an_error() {
        let (builder, _public_key) = create_consistency_check_fixture();

        assert_matches!(
            builder.is_consistent_with(
                CanisterRangesCheck::AllSubnetRanges,
                &state_with(RANGES, None),
            ),
            Err(DelegationValidationError::UnknownSubnet(subnet_id)) if subnet_id == SUBNET_0
        );
    }

    #[test]
    fn build_verified_returns_a_consistent_delegation() {
        let (builder, public_key) = create_consistency_check_fixture();

        let delegation = builder
            .build_verified(
                CanisterRangesFilter::CanisterFlat(CanisterId::from(150)),
                &state_with(RANGES, Some(&public_key)),
            )
            .expect("the delegation should be consistent with the state view");

        // The returned delegation should be built with the requested filter.
        assert!(
            path_exists(
                &delegation,
                &[b"subnet", SUBNET_0.get().as_ref(), b"canister_ranges"],
            ),
            "The delegation should carry the flat canister ranges"
        );
        assert!(
            !path_exists(&delegation, &[b"canister_ranges"]),
            "The tree canister ranges should have been purged"
        );
    }

    #[rstest]
    #[case::canister_flat(CanisterRangesFilter::CanisterFlat(CanisterId::from(150)), false, true)]
    #[case::canister_tree(CanisterRangesFilter::CanisterTree(CanisterId::from(150)), true, false)]
    #[case::subnet_flat(CanisterRangesFilter::SubnetFlat, false, true)]
    #[case::subnet_pruned(CanisterRangesFilter::SubnetPruned, false, false)]
    fn build_verified_serves_the_requested_ranges(
        #[case] canister_ranges_filter: CanisterRangesFilter,
        #[case] expects_tree_ranges: bool,
        #[case] expects_flat_ranges: bool,
    ) {
        let (builder, public_key) = create_consistency_check_fixture();

        let delegation = builder
            .build_verified(
                canister_ranges_filter,
                &state_with(RANGES, Some(&public_key)),
            )
            .expect("the delegation should be consistent with the state view");

        assert_eq!(
            path_exists(
                &delegation,
                &[b"subnet", SUBNET_0.get().as_ref(), b"canister_ranges"],
            ),
            expects_flat_ranges,
            "The delegation should be served with the requested canister ranges filter"
        );
        assert_eq!(
            path_exists(&delegation, &[b"canister_ranges"]),
            expects_tree_ranges,
            "The delegation should be served with the requested canister ranges filter"
        );
    }

    /// Only the filters for requests targeting a canister verify the canister ranges.
    #[rstest]
    #[case::canister_flat(CanisterRangesFilter::CanisterFlat(CanisterId::from(350)), false)]
    #[case::canister_tree(CanisterRangesFilter::CanisterTree(CanisterId::from(350)), false)]
    #[case::subnet_flat(CanisterRangesFilter::SubnetFlat, true)]
    #[case::subnet_pruned(CanisterRangesFilter::SubnetPruned, true)]
    fn build_verified_checks_the_ranges_only_for_canister_filters(
        #[case] canister_ranges_filter: CanisterRangesFilter,
        #[case] expects_success: bool,
    ) {
        let (builder, public_key) = create_consistency_check_fixture();
        // The state assigns canister 350 to the subnet, but the delegation does not certify it.
        let state = state_with(&[(0, 10), (100, 200), (300, 400)], Some(&public_key));

        let result = builder.build_verified(canister_ranges_filter, &state);

        if expects_success {
            assert_matches!(result, Ok(_));
        } else {
            assert_matches!(result, Err(DelegationVerificationError::Inconsistent));
        }
    }

    /// The public key is verified with every filter.
    #[rstest]
    fn build_verified_checks_the_public_key(
        #[values(
            CanisterRangesFilter::CanisterFlat(CanisterId::from(150)),
            CanisterRangesFilter::CanisterTree(CanisterId::from(150)),
            CanisterRangesFilter::SubnetFlat,
            CanisterRangesFilter::SubnetPruned
        )]
        canister_ranges_filter: CanisterRangesFilter,
    ) {
        let (builder, _public_key) = create_consistency_check_fixture();

        // A public key which does not match the certified one.
        let different_public_key = vec![9, 9, 9];
        assert_matches!(
            builder.build_verified(
                canister_ranges_filter,
                &state_with(RANGES, Some(&different_public_key)),
            ),
            Err(DelegationVerificationError::Inconsistent)
        );
    }

    #[rstest]
    fn build_verified_with_an_unknown_subnet_is_an_error(
        #[values(
            CanisterRangesFilter::CanisterFlat(CanisterId::from(150)),
            CanisterRangesFilter::CanisterTree(CanisterId::from(150)),
            CanisterRangesFilter::SubnetFlat,
            CanisterRangesFilter::SubnetPruned
        )]
        canister_ranges_filter: CanisterRangesFilter,
    ) {
        let (builder, _public_key) = create_consistency_check_fixture();

        assert_matches!(
            builder.build_verified(
                canister_ranges_filter,
                &state_with(RANGES, None),
            ),
            Err(DelegationVerificationError::Validation(
                DelegationValidationError::UnknownSubnet(subnet_id)
            )) if subnet_id == SUBNET_0
        );
    }

    #[rstest]
    #[case::canister_flat(
        CanisterRangesFilter::CanisterFlat(CanisterId::from(150)),
        CertificateDelegationFormat::Flat
    )]
    #[case::canister_tree(
        CanisterRangesFilter::CanisterTree(CanisterId::from(150)),
        CertificateDelegationFormat::Tree
    )]
    #[case::subnet_flat(CanisterRangesFilter::SubnetFlat, CertificateDelegationFormat::Flat)]
    #[case::subnet_pruned(
        CanisterRangesFilter::SubnetPruned,
        CertificateDelegationFormat::Pruned
    )]
    fn snapshot_serves_the_verified_delegation_with_its_format(
        #[case] canister_ranges_filter: CanisterRangesFilter,
        #[case] expected_format: CertificateDelegationFormat,
    ) {
        let (builder, public_key) = create_consistency_check_fixture();
        let builder = Arc::new(builder);
        let snapshot = NNSDelegationSnapshot(Some((builder.clone(), canister_ranges_filter)));
        let state = state_with(RANGES, Some(&public_key));
        let expected_delegation = builder
            .build_verified(canister_ranges_filter, &state)
            .expect("the delegation should be consistent with the state view");

        let (delegation, metadata) = snapshot
            .get_delegation_with_metadata(&state)
            .expect("the delegation should be consistent with the state view")
            .expect("the snapshot holds a delegation");

        assert_eq!(
            delegation, expected_delegation,
            "The snapshot should serve the delegation built with its canister ranges filter"
        );
        assert_eq!(
            snapshot.get_delegation(&state).unwrap(),
            Some(expected_delegation),
            "The snapshot should serve the same verified delegation with or without metadata"
        );
        assert_eq!(
            metadata.format, expected_format,
            "The metadata should report the format of the served delegation"
        );
    }
}
