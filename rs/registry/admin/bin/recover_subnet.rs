use crate::helpers::{
    get_proposer_and_sender, parse_proposal_url, shortened_subnet_string,
    summary_from_string_or_file,
};
use crate::types::{ProposalMetadata, ProposalPayload};
use crate::{ProposalTitle, SubnetDescriptor};
use async_trait::async_trait;
use clap::Parser;
use ic_admin_derive::derive_common_proposal_fields;
use ic_canister_client::{Agent, Sender};
use ic_management_canister_types_private::MasterPublicKeyId;
use ic_nns_common::types::NeuronId;
use ic_registry_nns_data_provider::registry::RegistryCanister;
use ic_types::{NodeId, PrincipalId, SubnetId, crypto::CryptoHash};
use registry_canister::mutations::do_recover_subnet;
use std::collections::BTreeMap;
use std::path::PathBuf;
use url::Url;

/// Sub-command to submit a proposal to update the recovery CUP of a subnet.
#[derive_common_proposal_fields]
#[derive(Parser, ProposalMetadata)]
pub(crate) struct ProposeToUpdateRecoveryCupCmd {
    #[clap(long, required = true, alias = "subnet-index")]
    /// The targeted subnet.
    subnet: SubnetDescriptor,

    #[clap(long)]
    /// Optional subnet that should handle `setup_initial_dkg` for subnet recovery.
    /// If not set, handling defaults to the NNS subnet.
    pub initial_dkg_subnet_id: Option<PrincipalId>,

    #[clap(long, required = true)]
    /// The height of the CUP
    pub height: u64,

    #[clap(long, required = true)]
    /// The block time to start from (nanoseconds from Epoch)
    pub time_ns: u64,

    #[clap(long, required = true)]
    /// The hash of the state
    pub state_hash: String,

    #[clap(long, num_args(1..))]
    /// Replace the members of the given subnet with these nodes
    pub replacement_nodes: Option<Vec<PrincipalId>>,

    /// A uri from which data to replace the registry local store should be
    /// downloaded
    #[clap(long)]
    pub registry_store_uri: Option<String>,

    /// The hash of the data that is to be retrieved at the registry store URI
    #[clap(long)]
    pub registry_store_hash: Option<String>,

    /// The registry version that should be used for the recovery cup
    #[clap(long)]
    pub registry_version: Option<u64>,

    /// Configuration for chain key:
    /// A list of chain key configurations to be requested from other subnets for this subnet,
    /// each with a subnet ID to request this key from.
    ///
    /// key_id: Master public key ID formatted as "Scheme:AlgorithmID:KeyName".
    /// pre_signatures_to_create_in_advance: Non-negative integer value.
    ///     Omit this for keys without pre-signatures (e.g., vetKD).
    /// max_queue_size: Integer value greater than or equal 1.
    /// subnet_id: Principal ID of a subnet holding the requested key.
    ///
    /// Example (note that all values, including integers, are represented as strings):
    ///
    /// ```
    /// --initial-chain-key-configs-to-request '[
    ///     {
    ///         "key_id": "ecdsa:Secp256k1:some_key_name_1",
    ///         "pre_signatures_to_create_in_advance": "99",
    ///         "max_queue_size": "155",
    ///         "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
    ///     },
    ///     {
    ///         "key_id": "schnorr:Bip340Secp256k1:some_key_name_2",
    ///         "pre_signatures_to_create_in_advance": "98",
    ///         "max_queue_size": "154",
    ///         "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
    ///     },
    ///     {
    ///         "key_id": "vetkd:Bls12_381_G2:some_key_name_3",
    ///         "max_queue_size": "154",
    ///         "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
    ///     }
    /// ]'
    /// ```
    #[clap(long)]
    pub initial_chain_key_configs_to_request: Option<String>,

    /// Configuration for chain key:
    /// The number of nanoseconds that a chain key signature request will time out.
    /// If none is specified, no request will time out.
    #[clap(long)]
    pub signature_request_timeout_ns: Option<u64>,

    /// Configuration for chain key:
    /// idkg key rotation period of a single node in milliseconds.
    /// If none is specified, key rotation is disabled.
    #[clap(long)]
    pub idkg_key_rotation_period_ms: Option<u64>,

    /// Configuration for chain key:
    /// Maximum number of pre-signature transcripts that can be worked on in parallel to fill the
    /// pre-signature stash.
    #[clap(long)]
    pub max_parallel_pre_signature_transcripts_in_creation: Option<u32>,
}

fn state_hash_from_hex(state_hash: &str) -> Result<CryptoHash, String> {
    let bytes = hex::decode(state_hash).map_err(|err| err.to_string())?;
    let hash = CryptoHash::try_from(bytes).map_err(|err| err.to_string())?;
    Ok(hash)
}

impl ProposalTitle for ProposeToUpdateRecoveryCupCmd {
    fn title(&self) -> String {
        match &self.proposal_title {
            Some(title) => title.clone(),
            None => format!(
                "Update recovery CatchUp Package of subnet: {} to height: {}",
                shortened_subnet_string(&self.subnet),
                self.height
            ),
        }
    }
}

fn parse_key_config_requests_option(
    maybe_value: &Option<String>,
) -> Vec<do_recover_subnet::KeyConfigRequest> {
    let Some(value) = maybe_value else {
        return vec![];
    };

    let raw: Vec<BTreeMap<String, String>> = serde_json::from_str(value)
        .unwrap_or_else(|err| panic!("Cannot parse `{value}` as JSON: {err}"));

    raw.iter()
        .map(|btree| {
            let subnet_id = Some(btree
                .get("subnet_id")
                .map(|key| {
                    key.parse::<PrincipalId>()
                        .unwrap_or_else(|_| panic!("Could not parse subnet_id: '{key}'"))
                })
                .expect("Each element of the JSON object must specify a 'subnet_id'."));

            let key_id = btree
                .get("key_id")
                .map(|key| {
                    key.parse::<MasterPublicKeyId>()
                        .unwrap_or_else(|_| panic!("Could not parse key_id: '{key}'"))
                })
                .expect("Each element of the JSON object must specify a 'key_id'.");

            let pre_signatures_to_create_in_advance =
                btree.get("pre_signatures_to_create_in_advance").map(|x| {
                    x.parse::<u32>()
                        .expect("pre_signatures_to_create_in_advance must be a u32.")
                });
            if key_id.requires_pre_signatures() && pre_signatures_to_create_in_advance.is_none() {
                panic!("JSON object must specify 'pre_signatures_to_create_in_advance' for key {key_id}.");
            }
            if !key_id.requires_pre_signatures() && pre_signatures_to_create_in_advance.is_some() {
                panic!("JSON object must not specify 'pre_signatures_to_create_in_advance' for key {key_id}.");
            }

            let max_queue_size = Some(btree
                .get("max_queue_size")
                .map(|x| x.parse::<u32>().expect("max_queue_size must be a u32"))
                .expect("Each element of the JSON object must specify a 'max_queue_size'."));

            let key_config = Some(do_recover_subnet::KeyConfig {
                key_id: Some(key_id),
                pre_signatures_to_create_in_advance,
                max_queue_size
            });

            do_recover_subnet::KeyConfigRequest { key_config, subnet_id }
        })
        .collect()
}

impl ProposeToUpdateRecoveryCupCmd {
    fn new_payload_for_subnet(
        &self,
        subnet_id: SubnetId,
    ) -> do_recover_subnet::RecoverSubnetPayload {
        let state_hash = state_hash_from_hex(&self.state_hash)
            .unwrap_or_else(|err| panic!("The provided state hash was invalid: {err}"))
            .into_vec();

        let replacement_nodes = self
            .replacement_nodes
            .clone()
            .map(|nodes| nodes.into_iter().map(NodeId::from).collect());

        let registry_store_uri = {
            let hash = self.registry_store_hash.clone().unwrap_or_default();
            let registry_version = self.registry_version.unwrap_or(0);
            self.registry_store_uri
                .clone()
                .map(|uri| (uri, hash, registry_version))
        };

        let chain_key_config = if self.signature_request_timeout_ns.is_none()
            && self.idkg_key_rotation_period_ms.is_none()
            && self
                .max_parallel_pre_signature_transcripts_in_creation
                .is_none()
            && self.initial_chain_key_configs_to_request.is_none()
        {
            None
        } else {
            let key_configs =
                parse_key_config_requests_option(&self.initial_chain_key_configs_to_request);
            Some(do_recover_subnet::InitialChainKeyConfig {
                key_configs,
                signature_request_timeout_ns: self.signature_request_timeout_ns,
                idkg_key_rotation_period_ms: self.idkg_key_rotation_period_ms,
                max_parallel_pre_signature_transcripts_in_creation: self
                    .max_parallel_pre_signature_transcripts_in_creation,
            })
        };

        do_recover_subnet::RecoverSubnetPayload {
            initial_dkg_subnet_id: self.initial_dkg_subnet_id.map(SubnetId::from),
            height: self.height,
            time_ns: self.time_ns,
            subnet_id: subnet_id.get(),
            state_hash,
            replacement_nodes,
            registry_store_uri,
            chain_key_config,
        }
    }
}

#[async_trait]
impl ProposalPayload<do_recover_subnet::RecoverSubnetPayload> for ProposeToUpdateRecoveryCupCmd {
    async fn payload(&self, agent: &Agent) -> do_recover_subnet::RecoverSubnetPayload {
        let registry_canister = RegistryCanister::new_with_agent(agent.clone());
        let subnet_id = self.subnet.get_id(&registry_canister).await;
        self.new_payload_for_subnet(subnet_id)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use ic_management_canister_types_private::{
        EcdsaCurve, EcdsaKeyId, SchnorrAlgorithm, SchnorrKeyId, VetKdCurve, VetKdKeyId,
    };
    use ic_types::PrincipalId;

    use super::*;

    fn minimal_recover_payload(
        subnet_id: SubnetId,
        height: u64,
        time_ns: u64,
        state_hash: String,
    ) -> do_recover_subnet::RecoverSubnetPayload {
        do_recover_subnet::RecoverSubnetPayload {
            subnet_id: subnet_id.get(),
            initial_dkg_subnet_id: None,
            height,
            time_ns,
            state_hash: state_hash_from_hex(&state_hash)
                .unwrap_or_else(|err| panic!("Invalid state hash: {err}"))
                .into_vec(),
            replacement_nodes: None,
            registry_store_uri: None,
            chain_key_config: None,
        }
    }

    fn empty_propose_to_recover_subnet_cmd(
        subnet_id: SubnetId,
        height: u64,
        time_ns: u64,
        state_hash: String,
    ) -> ProposeToUpdateRecoveryCupCmd {
        ProposeToUpdateRecoveryCupCmd {
            subnet: SubnetDescriptor::Id(subnet_id.get()),
            initial_dkg_subnet_id: None,
            test_neuron_proposer: false,
            dry_run: false,
            json: true,
            height,
            time_ns,
            state_hash,
            replacement_nodes: None,
            proposer: None,
            proposal_url: None,
            proposal_title: None,
            summary: None,
            summary_file: None,
            registry_store_uri: None,
            registry_store_hash: None,
            registry_version: None,
            initial_chain_key_configs_to_request: None,
            signature_request_timeout_ns: None,
            idkg_key_rotation_period_ms: None,
            max_parallel_pre_signature_transcripts_in_creation: None,
        }
    }

    #[test]
    fn cli_to_payload_conversion_works_for_chain_key_fields() {
        // Boilerplate stuff
        let subnet_id = SubnetId::from(PrincipalId::new_user_test_id(1));
        let height = 107428000;
        let time_ns = 1719241477392602354;
        let state_hash =
            "5d6601ac575f565b7c61d6bf5f9b25fa503bf7d756210a9a1fe8d8a32967f2e5".to_string();

        let initial_chain_key_configs_to_request = r#"[{
                "key_id": "ecdsa:Secp256k1:some_key_name_1",
                "pre_signatures_to_create_in_advance": "99",
                "max_queue_size": "155",
                "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
            },
            {
                "key_id": "schnorr:Bip340Secp256k1:some_key_name_2",
                "pre_signatures_to_create_in_advance": "98",
                "max_queue_size": "154",
                "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
            },
            {
                "key_id": "vetkd:Bls12_381_G2:some_key_name_3",
                "max_queue_size": "154",
                "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
            }]"#
        .to_string();
        let initial_chain_key_configs_to_request = Some(initial_chain_key_configs_to_request);
        let signature_request_timeout_ns = Some(111);
        let idkg_key_rotation_period_ms = Some(222);
        let max_parallel_pre_signature_transcripts_in_creation = Some(333);

        // Run code under test
        let cmd = ProposeToUpdateRecoveryCupCmd {
            initial_chain_key_configs_to_request,
            signature_request_timeout_ns,
            idkg_key_rotation_period_ms,
            max_parallel_pre_signature_transcripts_in_creation,
            ..empty_propose_to_recover_subnet_cmd(subnet_id, height, time_ns, state_hash.clone())
        };
        assert_eq!(
            cmd.new_payload_for_subnet(subnet_id),
            do_recover_subnet::RecoverSubnetPayload {
                chain_key_config: Some(do_recover_subnet::InitialChainKeyConfig {
                    key_configs: vec![
                        do_recover_subnet::KeyConfigRequest {
                            key_config: Some(do_recover_subnet::KeyConfig {
                                key_id: Some(MasterPublicKeyId::Ecdsa(EcdsaKeyId {
                                    curve: EcdsaCurve::Secp256k1,
                                    name: "some_key_name_1".to_string(),
                                })),
                                pre_signatures_to_create_in_advance: Some(99),
                                max_queue_size: Some(155),
                            }),
                            subnet_id: Some(
                                PrincipalId::from_str("gxevo-lhkam-aaaaa-aaaap-yai").unwrap()
                            ),
                        },
                        do_recover_subnet::KeyConfigRequest {
                            key_config: Some(do_recover_subnet::KeyConfig {
                                key_id: Some(MasterPublicKeyId::Schnorr(SchnorrKeyId {
                                    algorithm: SchnorrAlgorithm::Bip340Secp256k1,
                                    name: "some_key_name_2".to_string(),
                                })),
                                pre_signatures_to_create_in_advance: Some(98),
                                max_queue_size: Some(154),
                            }),
                            subnet_id: Some(
                                PrincipalId::from_str("gxevo-lhkam-aaaaa-aaaap-yai").unwrap()
                            ),
                        },
                        do_recover_subnet::KeyConfigRequest {
                            key_config: Some(do_recover_subnet::KeyConfig {
                                key_id: Some(MasterPublicKeyId::VetKd(VetKdKeyId {
                                    curve: VetKdCurve::Bls12_381_G2,
                                    name: "some_key_name_3".to_string(),
                                })),
                                pre_signatures_to_create_in_advance: None,
                                max_queue_size: Some(154),
                            }),
                            subnet_id: Some(
                                PrincipalId::from_str("gxevo-lhkam-aaaaa-aaaap-yai").unwrap()
                            ),
                        },
                    ],
                    signature_request_timeout_ns: Some(111),
                    idkg_key_rotation_period_ms: Some(222),
                    max_parallel_pre_signature_transcripts_in_creation: Some(333),
                }),
                ..minimal_recover_payload(subnet_id, height, time_ns, state_hash)
            },
        );
    }

    #[test]
    fn cli_to_payload_conversion_includes_initial_dkg_subnet_id() {
        let subnet_id = SubnetId::from(PrincipalId::new_user_test_id(1));
        let initial_dkg_subnet_id = PrincipalId::from_str("gxevo-lhkam-aaaaa-aaaap-yai").unwrap();
        let height = 1;
        let time_ns = 2;
        let state_hash =
            "5d6601ac575f565b7c61d6bf5f9b25fa503bf7d756210a9a1fe8d8a32967f2e5".to_string();
        let cmd = ProposeToUpdateRecoveryCupCmd {
            initial_dkg_subnet_id: Some(initial_dkg_subnet_id),
            ..empty_propose_to_recover_subnet_cmd(subnet_id, height, time_ns, state_hash)
        };

        assert_eq!(
            cmd.new_payload_for_subnet(subnet_id).initial_dkg_subnet_id,
            Some(SubnetId::from(initial_dkg_subnet_id))
        );
    }

    #[test]
    #[should_panic(expected = "expected a blob of length 32, got 31")]
    fn should_panic_when_state_hash_is_not_32_bytes_long() {
        let subnet_id = SubnetId::from(PrincipalId::new_user_test_id(1));
        let state_hash = "5d".repeat(31);
        let cmd = empty_propose_to_recover_subnet_cmd(
            subnet_id, /*height=*/ 1, /*time_ns=*/ 2, state_hash,
        );

        let _ = cmd.new_payload_for_subnet(subnet_id);
    }

    #[test]
    #[should_panic(
        expected = "must specify 'pre_signatures_to_create_in_advance' for key ecdsa:Secp256k1:some_key_name"
    )]
    fn should_panic_when_key_requiring_pre_signatures_is_missing_pre_signatures_to_create() {
        let initial_chain_key_configs_to_request = r#"[{
                "key_id": "ecdsa:Secp256k1:some_key_name",
                "max_queue_size": "155",
                "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
            }]"#
        .to_string();

        // This should panic when parsing the key config
        let _ = parse_key_config_requests_option(&Some(initial_chain_key_configs_to_request));
    }

    #[test]
    #[should_panic(
        expected = "must not specify 'pre_signatures_to_create_in_advance' for key vetkd:Bls12_381_G2:some_key_name"
    )]
    fn should_panic_when_key_not_requiring_pre_signatures_has_pre_signatures_to_create() {
        let initial_chain_key_configs_to_request = r#"[{
                "key_id": "vetkd:Bls12_381_G2:some_key_name",
                "pre_signatures_to_create_in_advance": "99",
                "max_queue_size": "155",
                "subnet_id": "gxevo-lhkam-aaaaa-aaaap-yai"
            }]"#
        .to_string();

        // This should panic when parsing the key config
        let _ = parse_key_config_requests_option(&Some(initial_chain_key_configs_to_request));
    }
}
