//! Integration tests of the subnet merging canister, with the artifacts of
//! merges (certificates, CUPs and manifests) produced by the tests themselves,
//! certified by a root key of the tests.

use candid::{CandidType, Decode, Encode, Principal};
use ic_base_types::PrincipalId;
use ic_certification::{Certificate, Delegation, HashTree, fork, label, leaf};
use ic_protobuf::types::v1 as pb;
use ic_state_manifest::{
    Manifest, builder::ManifestBuilder, encode_manifest, manifest_hash, merge::merge_manifests,
};
use ic_subnet_merging_canister::{
    AppendChunkArgs, Artifact, CupInfo, InitArgs, MAINNET_ROOT_KEY_DER, Merge, SubmitMergeArgs,
};
use ic_test_utilities_consensus::{fake::Fake, make_genesis};
use ic_types::{
    CryptoHashOfState, Height, RegistryVersion, Time,
    consensus::{
        HashedBlock,
        catchup::{CatchUpContent, CatchUpContentProtobufBytes, CatchUpPackage},
        dkg::DkgSummary,
    },
    crypto::{CryptoHash, Signable, crypto_hash},
    state_sync::CURRENT_STATE_SYNC_VERSION,
};
use ic_verify_bls_signature::PrivateKey;
use pocket_ic::{PocketIc, PocketIcBuilder, RejectResponse};
use prost::Message;

/// The size of the chunks that artifacts are uploaded in, small enough that
/// every artifact takes several chunks.
const CHUNK_SIZE: usize = 100;

fn private_key(seed: u8) -> PrivateKey {
    let mut bytes = [0; 32];
    bytes[31] = seed;
    PrivateKey::deserialize(&bytes).unwrap()
}

/// The DER encoding of the public key of `key`.
fn der_public_key(key: &PrivateKey) -> Vec<u8> {
    let der_prefix = &MAINNET_ROOT_KEY_DER[..MAINNET_ROOT_KEY_DER.len() - 96];
    [der_prefix, key.public_key().serialize().as_slice()].concat()
}

fn subnet_id(id: u64) -> Principal {
    PrincipalId::new_subnet_test_id(id).0
}

/// A certificate signed by `key`, holding the public key of `subnet_id`.
fn certificate(
    subnet_id: Principal,
    subnet_public_key: &PrivateKey,
    key: &PrivateKey,
    delegation: Option<Delegation>,
) -> Certificate {
    // The labels of a tree are sorted.
    let tree: HashTree = fork(
        label(
            "subnet",
            label(
                subnet_id.as_slice().to_vec(),
                label("public_key", leaf(der_public_key(subnet_public_key))),
            ),
        ),
        label("time", leaf(vec![0])),
    );
    let message = [b"\x0Dic-state-root".as_slice(), &tree.digest()].concat();
    Certificate {
        tree,
        signature: key.sign(&message).serialize().to_vec(),
        delegation,
    }
}

fn encode_certificate(certificate: &Certificate) -> Vec<u8> {
    serde_cbor::to_vec(certificate).unwrap()
}

/// A certificate of `subnet_id` for its own public key, delegated by
/// `root_key`.
fn delegated_certificate(
    subnet_id: Principal,
    subnet_key: &PrivateKey,
    root_key: &PrivateKey,
) -> Certificate {
    let delegation = Delegation {
        subnet_id: subnet_id.as_slice().to_vec(),
        certificate: encode_certificate(&certificate(subnet_id, subnet_key, root_key, None)),
    };
    certificate(subnet_id, subnet_key, subnet_key, Some(delegation))
}

/// A CUP with the height, time, registry version and state hash of `info`,
/// signed by `key` if given.
fn cup(info: &CupInfo, key: Option<&PrivateKey>) -> Vec<u8> {
    let mut summary = DkgSummary::fake();
    summary.height = Height::new(info.height);
    summary.registry_version = RegistryVersion::from(info.registry_version);
    let genesis = make_genesis(summary);
    let mut block = genesis.content.block.clone().into_inner();
    block.context.time = Time::from_nanos_since_unix_epoch(info.time_nanos);
    let cup = CatchUpPackage {
        content: CatchUpContent::new(
            HashedBlock::new(crypto_hash, block),
            genesis.content.random_beacon.clone(),
            CryptoHashOfState::from(CryptoHash(info.state_hash.clone())),
            None,
        ),
        signature: genesis.signature.clone(),
    };
    let mut proto = pb::CatchUpPackage::from(cup);
    if let Some(key) = key {
        let message = CatchUpContentProtobufBytes::from(&proto).as_signed_bytes();
        proto.signature = key.sign(&message).serialize().to_vec();
    }
    proto.encode_to_vec()
}

/// A manifest of a state with the given files, given in the order of their
/// paths.
fn manifest(files: &[(&str, &[u8])]) -> Manifest {
    let mut builder = ManifestBuilder::new(CURRENT_STATE_SYNC_VERSION);
    for (path, contents) in files {
        builder.append_single_chunk_file(path, contents);
    }
    builder.build().unwrap()
}

/// The artifacts of a merge, and the CUPs the canister is expected to record
/// for it.
#[derive(Clone)]
struct Submission {
    source_subnet_id: Principal,
    destination_subnet_id: Principal,
    artifacts: Vec<(Artifact, Vec<u8>)>,
    expected: Merge,
}

struct Keys {
    root: PrivateKey,
    source: PrivateKey,
    destination: PrivateKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            root: private_key(1),
            source: private_key(2),
            destination: private_key(3),
        }
    }
}

impl Submission {
    /// A valid merge, where the certificate of the source subnet is signed with
    /// the root key and the one of the destination subnet through a delegation.
    fn new(keys: &Keys) -> Self {
        let source_subnet_id = subnet_id(1);
        let destination_subnet_id = subnet_id(2);
        let source_manifest = manifest(&[
            ("canister_states/00000000001000000101/canister.pbuf", b"c2"),
            ("system_metadata.pbuf", b"source"),
        ]);
        let destination_manifest = manifest(&[
            ("canister_states/00000000000000010101/canister.pbuf", b"c1"),
            ("system_metadata.pbuf", b"destination"),
        ]);
        let merged_manifest = merge_manifests(&destination_manifest, &source_manifest).unwrap();
        let expected = Merge {
            source_cup: CupInfo {
                subnet_id: source_subnet_id,
                height: 1_000,
                time_nanos: 10,
                registry_version: 100,
                state_hash: manifest_hash(&source_manifest).to_vec(),
            },
            destination_cup: CupInfo {
                subnet_id: destination_subnet_id,
                height: 2_000,
                time_nanos: 20,
                registry_version: 101,
                state_hash: manifest_hash(&destination_manifest).to_vec(),
            },
            merged_cup: CupInfo {
                subnet_id: destination_subnet_id,
                height: 2_100,
                time_nanos: 30,
                registry_version: 102,
                state_hash: manifest_hash(&merged_manifest).to_vec(),
            },
        };
        let artifacts = vec![
            (
                Artifact::SourceCertificate,
                encode_certificate(&certificate(
                    source_subnet_id,
                    &keys.source,
                    &keys.root,
                    None,
                )),
            ),
            (
                Artifact::SourceCup,
                cup(&expected.source_cup, Some(&keys.source)),
            ),
            (Artifact::SourceManifest, encode_manifest(&source_manifest)),
            (
                Artifact::DestinationCertificate,
                encode_certificate(&delegated_certificate(
                    destination_subnet_id,
                    &keys.destination,
                    &keys.root,
                )),
            ),
            (
                Artifact::DestinationCup,
                cup(&expected.destination_cup, Some(&keys.destination)),
            ),
            (
                Artifact::DestinationManifest,
                encode_manifest(&destination_manifest),
            ),
            (Artifact::MergedCup, cup(&expected.merged_cup, None)),
            (Artifact::MergedManifest, encode_manifest(&merged_manifest)),
        ];
        Self {
            source_subnet_id,
            destination_subnet_id,
            artifacts,
            expected,
        }
    }

    fn with(mut self, artifact: Artifact, bytes: Vec<u8>) -> Self {
        self.artifacts
            .iter_mut()
            .find(|(a, _)| *a == artifact)
            .unwrap()
            .1 = bytes;
        self
    }

    fn without(mut self, artifact: Artifact) -> Self {
        self.artifacts.retain(|(a, _)| *a != artifact);
        self
    }
}

struct Setup {
    pic: PocketIc,
    canister_id: Principal,
    uploader: Principal,
    controller: Principal,
    init_args: InitArgs,
}

impl Setup {
    fn new(keys: &Keys) -> Self {
        let pic = PocketIcBuilder::new().with_application_subnet().build();
        let controller = Principal::self_authenticating(b"controller");
        let uploader = Principal::self_authenticating(b"uploader");
        let canister_id = pic.create_canister_with_settings(Some(controller), None);
        pic.add_cycles(canister_id, 100_000_000_000_000);
        let init_args = InitArgs {
            whitelist: vec![uploader],
            root_key: Some(der_public_key(&keys.root)),
        };
        pic.install_canister(
            canister_id,
            wasm(),
            Encode!(&init_args).unwrap(),
            Some(controller),
        );
        Self {
            pic,
            canister_id,
            uploader,
            controller,
            init_args,
        }
    }

    fn update<T: CandidType>(
        &self,
        sender: Principal,
        method: &str,
        arg: &T,
    ) -> Result<Vec<u8>, RejectResponse> {
        self.pic
            .update_call(self.canister_id, sender, method, Encode!(arg).unwrap())
    }

    fn append_chunk(&self, sender: Principal, args: &AppendChunkArgs) -> Result<(), String> {
        self.update(sender, "append_chunk", args)
            .map(|reply| Decode!(&reply, ()).unwrap())
            .map_err(|err| err.reject_message)
    }

    fn upload(&self, artifacts: &[(Artifact, Vec<u8>)]) {
        for (artifact, bytes) in artifacts {
            for (index, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
                self.append_chunk(
                    self.uploader,
                    &AppendChunkArgs {
                        artifact: *artifact,
                        offset: (index * CHUNK_SIZE) as u64,
                        chunk: chunk.to_vec(),
                    },
                )
                .unwrap();
            }
        }
    }

    fn clear_staged(&self) {
        let reply = self.update(self.uploader, "clear_staged", &()).unwrap();
        Decode!(&reply, ()).unwrap();
    }

    fn staged_sizes(&self) -> Vec<(Artifact, u64)> {
        let reply = self
            .pic
            .query_call(
                self.canister_id,
                self.uploader,
                "get_staged_sizes",
                Encode!().unwrap(),
            )
            .unwrap();
        Decode!(&reply, Vec<(Artifact, u64)>).unwrap()
    }

    fn submit(&self, merge: &Submission) -> Result<(), String> {
        self.update(
            self.uploader,
            "submit_merge",
            &SubmitMergeArgs {
                source_subnet_id: merge.source_subnet_id,
                destination_subnet_id: merge.destination_subnet_id,
            },
        )
        .map(|reply| Decode!(&reply, ()).unwrap())
        .map_err(|err| err.reject_message)
    }

    fn upload_and_submit(&self, merge: &Submission) -> Result<(), String> {
        self.upload(&merge.artifacts);
        self.submit(merge)
    }

    fn merge(&self, source_subnet_id: Principal) -> Option<Merge> {
        // Anyone can look up merges.
        let reply = self
            .pic
            .query_call(
                self.canister_id,
                Principal::anonymous(),
                "get_merge",
                Encode!(&source_subnet_id).unwrap(),
            )
            .unwrap();
        Decode!(&reply, Option<Merge>).unwrap()
    }

    fn upgrade(&self) {
        self.pic
            .upgrade_canister(
                self.canister_id,
                wasm(),
                Encode!(&self.init_args).unwrap(),
                Some(self.controller),
            )
            .unwrap();
    }
}

fn wasm() -> Vec<u8> {
    let path = std::env::var("SUBNET_MERGING_CANISTER_WASM_PATH")
        .expect("SUBNET_MERGING_CANISTER_WASM_PATH is not set");
    std::fs::read(path).unwrap()
}

#[test]
fn records_a_valid_merge() {
    let keys = Keys::new();
    let setup = Setup::new(&keys);
    let merge = Submission::new(&keys);

    setup.upload(&merge.artifacts);
    let expected_sizes: Vec<_> = merge
        .artifacts
        .iter()
        .map(|(artifact, bytes)| (*artifact, bytes.len() as u64))
        .collect();
    let mut sizes = setup.staged_sizes();
    sizes.sort();
    assert_eq!(sizes, expected_sizes);

    assert_eq!(setup.merge(merge.source_subnet_id), None);
    setup.submit(&merge).unwrap();
    assert_eq!(
        setup.merge(merge.source_subnet_id),
        Some(merge.expected.clone())
    );
    assert_eq!(setup.merge(merge.destination_subnet_id), None);
    // The artifacts are no longer staged.
    assert_eq!(setup.staged_sizes(), vec![]);

    // The merge of a source subnet is recorded only once.
    let err = setup.upload_and_submit(&merge).unwrap_err();
    assert!(err.contains("is already recorded"), "{err}");

    // The merge stays recorded across upgrades.
    setup.upgrade();
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
}

#[test]
fn only_whitelisted_principals_can_upload_and_submit() {
    let keys = Keys::new();
    let setup = Setup::new(&keys);
    let merge = Submission::new(&keys);
    let stranger = Principal::self_authenticating(b"stranger");

    let err = setup
        .append_chunk(
            stranger,
            &AppendChunkArgs {
                artifact: Artifact::SourceCup,
                offset: 0,
                chunk: vec![1],
            },
        )
        .unwrap_err();
    assert!(err.contains("is not whitelisted"), "{err}");

    setup.upload(&merge.artifacts);
    let err = setup
        .update(
            stranger,
            "submit_merge",
            &SubmitMergeArgs {
                source_subnet_id: merge.source_subnet_id,
                destination_subnet_id: merge.destination_subnet_id,
            },
        )
        .unwrap_err()
        .reject_message;
    assert!(err.contains("is not whitelisted"), "{err}");
    assert_eq!(setup.merge(merge.source_subnet_id), None);
}

#[test]
fn chunks_must_be_appended_in_order() {
    let keys = Keys::new();
    let setup = Setup::new(&keys);
    let args = |offset: u64| AppendChunkArgs {
        artifact: Artifact::SourceCup,
        offset,
        chunk: vec![1, 2, 3],
    };

    setup.append_chunk(setup.uploader, &args(0)).unwrap();
    // A retry of the call above is rejected, as is a gap.
    for offset in [0, 4] {
        let err = setup
            .append_chunk(setup.uploader, &args(offset))
            .unwrap_err();
        assert!(err.contains("3 bytes of SourceCup are staged"), "{err}");
    }
    setup.append_chunk(setup.uploader, &args(3)).unwrap();
    assert_eq!(setup.staged_sizes(), vec![(Artifact::SourceCup, 6)]);

    setup.clear_staged();
    assert_eq!(setup.staged_sizes(), vec![]);
}

#[test]
fn rejects_invalid_merges() {
    let keys = Keys::new();
    let setup = Setup::new(&keys);
    let valid = Submission::new(&keys);
    let other_key = private_key(4);

    let artifact = |artifact: Artifact| {
        valid
            .artifacts
            .iter()
            .find(|(a, _)| *a == artifact)
            .unwrap()
            .1
            .clone()
    };
    let destination_manifest =
        ic_state_manifest::decode_manifest(&artifact(Artifact::DestinationManifest)).unwrap();
    let other_state_hash = manifest_hash(&manifest(&[("system_metadata.pbuf", b"other")])).to_vec();
    let source_cup = &valid.expected.source_cup;
    let merged_cup = &valid.expected.merged_cup;

    let cases = vec![
        (
            "a missing artifact",
            valid.clone().without(Artifact::MergedManifest),
            "MergedManifest is not staged",
        ),
        (
            "the same subnet as source and destination",
            Submission {
                destination_subnet_id: valid.source_subnet_id,
                ..valid.clone()
            },
            "the source and destination subnets are both",
        ),
        (
            "a certificate signed with another root key",
            valid.clone().with(
                Artifact::SourceCertificate,
                encode_certificate(&certificate(
                    valid.source_subnet_id,
                    &keys.source,
                    &other_key,
                    None,
                )),
            ),
            "the signature of the certificate is invalid",
        ),
        (
            "a certificate for another subnet",
            valid.clone().with(
                Artifact::SourceCertificate,
                encode_certificate(&certificate(
                    valid.destination_subnet_id,
                    &keys.source,
                    &keys.root,
                    None,
                )),
            ),
            "the certificate does not contain the public key of subnet",
        ),
        (
            "a certificate delegated to another subnet",
            valid.clone().with(
                Artifact::SourceCertificate,
                artifact(Artifact::DestinationCertificate),
            ),
            "the certificate is delegated to subnet",
        ),
        (
            "a delegation signed with another root key",
            valid.clone().with(
                Artifact::DestinationCertificate,
                encode_certificate(&delegated_certificate(
                    valid.destination_subnet_id,
                    &keys.destination,
                    &other_key,
                )),
            ),
            "delegation: the signature of the certificate is invalid",
        ),
        (
            "a CUP signed with another key",
            valid
                .clone()
                .with(Artifact::SourceCup, cup(source_cup, Some(&other_key))),
            "the signature of the CUP is invalid",
        ),
        (
            "a CUP for another state",
            valid.clone().with(
                Artifact::SourceCup,
                cup(
                    &CupInfo {
                        state_hash: other_state_hash.clone(),
                        ..source_cup.clone()
                    },
                    Some(&keys.source),
                ),
            ),
            "manifest root hash mismatch",
        ),
        (
            "a malformed manifest",
            valid
                .clone()
                .with(Artifact::DestinationManifest, vec![1, 2, 3]),
            "destination subnet",
        ),
        (
            "a merged manifest that is not the merge of the two manifests",
            valid
                .clone()
                .with(
                    Artifact::MergedCup,
                    cup(
                        &CupInfo {
                            state_hash: manifest_hash(&destination_manifest).to_vec(),
                            ..merged_cup.clone()
                        },
                        None,
                    ),
                )
                .with(
                    Artifact::MergedManifest,
                    encode_manifest(&destination_manifest),
                ),
            "the merged manifest is not the result of merging",
        ),
        (
            "a merged CUP for another state",
            valid.clone().with(
                Artifact::MergedCup,
                cup(
                    &CupInfo {
                        state_hash: other_state_hash.clone(),
                        ..merged_cup.clone()
                    },
                    None,
                ),
            ),
            "merged manifest: manifest root hash mismatch",
        ),
        (
            "a merged CUP below the CUP of the destination subnet",
            valid.clone().with(
                Artifact::MergedCup,
                cup(
                    &CupInfo {
                        height: valid.expected.destination_cup.height,
                        ..merged_cup.clone()
                    },
                    None,
                ),
            ),
            "not above the height 2000 of the CUP of the destination subnet",
        ),
        (
            "a merged CUP before the CUP of the source subnet",
            valid.clone().with(
                Artifact::MergedCup,
                cup(
                    &CupInfo {
                        time_nanos: source_cup.time_nanos,
                        ..merged_cup.clone()
                    },
                    None,
                ),
            ),
            "of the CUP of the source subnet",
        ),
    ];

    for (description, merge, expected_error) in cases {
        setup.clear_staged();
        let err = setup
            .upload_and_submit(&merge)
            .expect_err(&format!("accepted {description}"));
        assert!(
            err.contains(expected_error),
            "expected an error containing {expected_error:?} for {description}, got: {err}"
        );
        assert_eq!(setup.merge(merge.source_subnet_id), None);
        // A rejected submission keeps the artifacts staged.
        assert_eq!(setup.staged_sizes().len(), merge.artifacts.len());
    }

    // The valid merge is still accepted afterwards.
    setup.clear_staged();
    setup.upload_and_submit(&valid).unwrap();
    assert_eq!(setup.merge(valid.source_subnet_id), Some(valid.expected));
}
