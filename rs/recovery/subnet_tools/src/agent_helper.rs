use ic_agent::{Agent, Certificate, hash_tree::Label, lookup_value};
use ic_base_types::{CanisterId, SubnetId};
use ic_crypto_utils_threshold_sig_der::{
    parse_threshold_sig_key_from_der, parse_threshold_sig_key_from_pem_file, public_key_to_der,
};
use ic_recovery::{
    error::{RecoveryError, RecoveryResult},
    file_sync_helper::{read_bytes, write_bytes},
    util::{block_on, write_public_key_to_file},
};
use ic_types::Time;
use slog::{Logger, debug, info};
use url::Url;

use std::{fmt::Display, path::Path, str::FromStr};

const NNS_REGISTRY_CANISTER_ID: &str = "rwlgt-iiaaa-aaaaa-aaaaa-cai";

const SUBNET_LABEL: &[u8] = b"subnet";
const PUBLIC_KEY_LABEL: &[u8] = b"public_key";
const TIME_LABEL: &[u8] = b"time";

type StorageType = Vec<u8>;

/// Wrapper around the raw state tree of the NNS subnet with some utility functions.
///
/// Note: the state tree is pruned to include only the public key of a single subnet.
pub struct StateTree {
    certificate: Certificate,
    subnet_id: SubnetId,
}

impl StateTree {
    /// Saves the raw state tree to the disk, in CBOR format.
    pub fn save_to_file(&self, path: &Path) -> RecoveryResult<()> {
        serde_cbor_2::to_vec(&self.certificate)
            .map_err(|err| agent_error("Failed to serialize the state tree", err))
            .and_then(|bytes| write_bytes(path, bytes))
            .map_err(|err| agent_error("Failed to write the state tree to disk", err))
    }

    /// Reads the raw state tree from the disk.
    pub fn read_from_file(path: &Path, subnet_id: SubnetId) -> RecoveryResult<Self> {
        let serialized_state_tree = read_bytes(path)
            .map_err(|err| agent_error("Failed to read the state tree from the disk", err))?;

        let certificate = serde_cbor_2::from_slice(serialized_state_tree.as_slice())
            .map_err(|err| agent_error("Failed to deserialize the state tree", err))?;

        Ok(Self {
            subnet_id,
            certificate,
        })
    }

    /// Extracts the public key from the raw state tree and saves it to the disk.
    pub fn save_public_key_to_file(&self, path: &Path) -> RecoveryResult<()> {
        self.lookup_public_key()
            .and_then(|public_key| write_public_key_to_file(public_key, path))
            .map_err(|err| agent_error("Failed to write the public key to disk", err))
    }

    pub fn lookup_public_key(&self) -> RecoveryResult<&[u8]> {
        lookup_value(
            &self.certificate,
            create_path(self.subnet_id, PUBLIC_KEY_LABEL),
        )
        .map_err(|err| agent_error("Failed to retrieve the public key", err))
    }

    /// Extracts the time at which the state tree was certified.
    pub fn lookup_time(&self) -> RecoveryResult<Time> {
        let mut time = lookup_value(&self.certificate, [TIME_LABEL])
            .map_err(|err| agent_error("Failed to retrieve the time", err))?;
        let nanos = leb128::read::unsigned(&mut time)
            .map_err(|err| agent_error("Failed to decode the time", err))?;
        Ok(Time::from_nanos_since_unix_epoch(nanos))
    }
}

/// Wrapper around [Agent]  with some utility functions.
pub struct AgentHelper {
    agent: Agent,
    nns_registry: CanisterId,
    logger: Logger,
}

impl AgentHelper {
    /// Creates a new instance of [AgentHelper].
    ///
    /// When the `nns_public_key_path` argument is not specified, the mainnet root key will be
    /// used.
    ///
    /// Returns an error when the underlying [Agent] fails to build or when there is something
    /// wrong with the provided NNS public key.
    pub fn new(
        nns_url: &Url,
        nns_public_key_path: Option<&Path>,
        logger: Logger,
    ) -> RecoveryResult<Self> {
        let agent = Agent::builder()
            .with_url(nns_url.to_string())
            .build()
            .map_err(|err| agent_error("Failed to build an Agent", err))?;

        // If we don't set a root key, the [Agent] will use the mainnet root key.
        if let Some(nns_public_key_path) = nns_public_key_path {
            info!(
                logger,
                "Reading the NNS public key from {}",
                nns_public_key_path.display()
            );

            let nns_public_key = parse_threshold_sig_key_from_pem_file(nns_public_key_path)
                .map_err(|err| agent_error("Failed to parse NNS public key", err))?;
            let der_bytes = public_key_to_der(&nns_public_key.into_bytes())
                .map_err(|err| agent_error("Failed to convert the NNS public key to DER", err))?;

            agent.set_root_key(der_bytes);
        }

        let nns_registry = CanisterId::from_str(NNS_REGISTRY_CANISTER_ID)
            .map_err(|err| agent_error("Failed to parse NNS registry canister id", err))?;

        Ok(Self {
            agent,
            nns_registry,
            logger,
        })
    }

    /// Reads the state tree of the NNS subnet, pruned to contain only the path
    /// `/subnet/$subnet_id/public_key`.
    ///
    /// The state tree is read from the NNS subnet rather than from the subnet itself, because the
    /// subnet may be halted: a halted subnet only serves the certificate of the height it halted
    /// at, which [Agent] rejects as stale a few minutes later. The NNS subnet's state tree holds the
    /// public keys of all subnets, and its certificate is signed with the NNS public key directly.
    ///
    /// See: https://internetcomputer.org/docs/current/references/ic-interface-spec#state-tree-subnet
    /// for more information
    pub fn read_subnet_data(&self, subnet_id: SubnetId) -> RecoveryResult<StateTree> {
        // With the registry canister as the effective canister, the request is routed to the NNS
        // subnet.
        let certificate = block_on(self.agent.read_state_raw(
            vec![create_path(subnet_id, PUBLIC_KEY_LABEL)],
            self.nns_registry.get().0,
        ))
        .map_err(|err| agent_error("Failed to read the state tree", err))?;

        debug!(self.logger, "State tree: {:#?}", certificate.tree);

        Ok(StateTree {
            certificate,
            subnet_id,
        })
    }

    /// Validates that the state tree is signed with the NNS public key, without a delegation, i.e.
    /// that it is the state tree of the NNS subnet.
    ///
    /// The time of the certificate is not checked, so a state tree saved to the disk can be
    /// validated at any time later. The time is logged instead: if the subnet public key has
    /// changed since then, it explains why the CUP fails to validate against it.
    pub fn validate_state_tree(&self, state_tree: &StateTree) -> RecoveryResult<()> {
        info!(
            self.logger,
            "Validating the state tree certified at {}",
            state_tree.lookup_time()?
        );
        validate_nns_state_tree(
            &state_tree.certificate,
            &self.agent.read_root_key(),
            &self.nns_registry,
        )
    }
}

/// Implementation of [AgentHelper::validate_state_tree].
fn validate_nns_state_tree(
    certificate: &Certificate,
    nns_public_key_der: &[u8],
    nns_registry: &CanisterId,
) -> RecoveryResult<()> {
    if certificate.delegation.is_some() {
        return Err(RecoveryError::ValidationFailed(
            "Failed to verify the state tree: it is signed with a delegation, so it is not the \
             state tree of the NNS subnet"
                .to_string(),
        ));
    }

    let nns_public_key = parse_threshold_sig_key_from_der(nns_public_key_der)
        .map_err(|err| agent_error("Failed to parse the NNS public key", err))?;
    let certificate_bytes = serde_cbor_2::to_vec(certificate)
        .map_err(|err| agent_error("Failed to serialize the state tree", err))?;

    // Without a delegation, the effective canister ID plays no role.
    ic_certification::verify_certificate(&certificate_bytes, nns_registry, &nns_public_key)
        .map_err(|err| RecoveryError::validation_failed("Failed to verify the state tree", err))?;

    Ok(())
}

fn agent_error(message: impl Display, error: impl Display) -> RecoveryError {
    RecoveryError::AgentError(format!("{message}: {error}"))
}

fn create_path(subnet_id: SubnetId, label: &[u8]) -> Vec<Label<StorageType>> {
    vec![
        SUBNET_LABEL.into(),
        subnet_id.get().as_slice().into(),
        label.into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_base_types::PrincipalId;
    use ic_certification_test_utils::{
        CertificateBuilder, CertificateData, encoded_time, serialize_to_cbor,
    };
    use ic_crypto_tree_hash::{FlatMap, LabeledTree};
    use ic_test_utilities_tmpdir::tmpdir;

    const SUBNET_PUBLIC_KEY: &[u8] = b"public key of the subnet";

    fn subnet_id() -> SubnetId {
        SubnetId::from(PrincipalId::new_subnet_test_id(1))
    }

    fn nns_registry() -> CanisterId {
        CanisterId::from_str(NNS_REGISTRY_CANISTER_ID).unwrap()
    }

    /// The state tree of the NNS subnet, pruned to `/subnet/<subnet_id>/public_key`, at `time`.
    fn pruned_nns_state_tree(time: u64) -> CertificateData {
        let label = |bytes: &[u8]| ic_crypto_tree_hash::Label::from(bytes.to_vec());
        let subtree =
            |label, tree| LabeledTree::SubTree(FlatMap::from_key_values(vec![(label, tree)]));
        CertificateData::CustomTree(LabeledTree::SubTree(FlatMap::from_key_values(vec![
            (
                label(SUBNET_LABEL),
                subtree(
                    label(subnet_id().get_ref().as_slice()),
                    subtree(
                        label(PUBLIC_KEY_LABEL),
                        LabeledTree::Leaf(SUBNET_PUBLIC_KEY.to_vec()),
                    ),
                ),
            ),
            (label(b"time"), LabeledTree::Leaf(encoded_time(time))),
        ])))
    }

    /// Saves the certificate to the disk the way the validation steps do, and reads it back.
    fn save_and_read_state_tree(certificate_cbor: &[u8]) -> StateTree {
        let certificate: Certificate = serde_cbor_2::from_slice(certificate_cbor).unwrap();
        let dir = tmpdir("state_tree");
        let path = dir.path().join("pruned_state_tree.cbor");
        StateTree {
            certificate,
            subnet_id: subnet_id(),
        }
        .save_to_file(&path)
        .unwrap();

        StateTree::read_from_file(&path, subnet_id()).unwrap()
    }

    fn der(public_key: ic_types::crypto::threshold_sig::ThresholdSigPublicKey) -> Vec<u8> {
        public_key_to_der(&public_key.into_bytes()).unwrap()
    }

    #[test]
    fn validates_state_tree_regardless_of_its_age() {
        // Certified one nanosecond after the epoch, i.e. long before now.
        let (_, nns_public_key, certificate_cbor) =
            CertificateBuilder::new(pruned_nns_state_tree(1)).build();
        let state_tree = save_and_read_state_tree(&certificate_cbor);

        validate_nns_state_tree(
            &state_tree.certificate,
            &der(nns_public_key),
            &nns_registry(),
        )
        .unwrap();
        assert_eq!(state_tree.lookup_public_key().unwrap(), SUBNET_PUBLIC_KEY);
    }

    #[test]
    fn looks_up_the_time_of_the_state_tree() {
        let time = 1_700_000_000_123_456_789;
        let (_, _, certificate_cbor) = CertificateBuilder::new(pruned_nns_state_tree(time)).build();
        let state_tree = save_and_read_state_tree(&certificate_cbor);

        assert_eq!(
            state_tree.lookup_time().unwrap(),
            Time::from_nanos_since_unix_epoch(time)
        );
    }

    #[test]
    fn rejects_state_tree_signed_with_another_key() {
        let (_, _, certificate_cbor) = CertificateBuilder::new(pruned_nns_state_tree(1)).build();
        let (_, other_public_key, _) = CertificateBuilder::new(pruned_nns_state_tree(1)).build();
        let state_tree = save_and_read_state_tree(&certificate_cbor);

        let result = validate_nns_state_tree(
            &state_tree.certificate,
            &der(other_public_key),
            &nns_registry(),
        );

        assert!(
            matches!(result, Err(RecoveryError::ValidationFailed(_))),
            "{result:?}"
        );
    }

    #[test]
    fn rejects_state_tree_signed_with_a_delegation() {
        // A certificate of another subnet, delegated by the NNS for a range including the registry
        // canister, so that it would pass `ic_certification::verify_certificate`.
        let delegated_subnet_id = SubnetId::from(PrincipalId::new_subnet_test_id(2));
        let (certificate, nns_public_key, _) = CertificateBuilder::new(pruned_nns_state_tree(1))
            .with_delegation(CertificateBuilder::new(CertificateData::SubnetData {
                subnet_id: delegated_subnet_id,
                canister_id_ranges: vec![(nns_registry(), nns_registry())],
            }))
            .build();
        let certificate_cbor = serialize_to_cbor(&certificate);
        ic_certification::verify_certificate(&certificate_cbor, &nns_registry(), &nns_public_key)
            .unwrap();
        let state_tree = save_and_read_state_tree(&certificate_cbor);

        let result = validate_nns_state_tree(
            &state_tree.certificate,
            &der(nns_public_key),
            &nns_registry(),
        );

        assert!(
            matches!(result, Err(RecoveryError::ValidationFailed(ref err)) if err.contains("delegation")),
            "{result:?}"
        );
    }
}
