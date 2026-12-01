//! Integration tests of the subnet merging canister, with the artifacts of
//! merges (CUPs and manifests) produced by the tests themselves, signed with
//! keys of the tests, which the tests add to the registry canister.

use candid::{CandidType, Decode, Encode, Principal};
use ic_base_types::{PrincipalId, SubnetId};
use ic_nns_constants::{GOVERNANCE_CANISTER_ID, REGISTRY_CANISTER_ID};
use ic_protobuf::registry::crypto::v1::{AlgorithmId, PublicKey as PublicKeyProto};
use ic_protobuf::types::v1 as pb;
use ic_registry_keys::make_crypto_threshold_signing_pubkey_key;
use ic_registry_transport::{
    delete, deserialize_atomic_mutate_response, deserialize_get_latest_version_response, insert,
    pb::v1::{RegistryAtomicMutateRequest, RegistryMutation},
    update, upsert,
};
use ic_state_manifest::{
    ChunkInfo, DEFAULT_CHUNK_SIZE, FileInfo, Manifest,
    builder::ManifestBuilder,
    encode_manifest,
    hash::{ManifestHash, file_hasher},
    manifest_hash,
    merge::merge_manifests,
    write_chunk_hash,
};
use ic_subnet_merging_canister::{
    AppendChunkArgs, Artifact, CupInfo, InitArgs, Merge, SubmitMergeArgs,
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
use pocket_ic::common::rest::{IcpFeatures, IcpFeaturesConfig};
use pocket_ic::{PocketIc, PocketIcBuilder, RejectResponse};
use prost::Message;
use std::ops::Range;
use std::path::PathBuf;

/// The size of the chunks that artifacts are uploaded in, small enough that
/// every artifact takes several chunks.
const CHUNK_SIZE: usize = 100;

/// The size of the chunks that the artifacts of a mainnet-sized merge are
/// uploaded in: as large as an ingress message to an application subnet
/// (2 MiB) allows, with room for the rest of the message.
const MAINNET_SIZED_CHUNK_SIZE: usize = 1_900_000;

/// The number of canisters on each of the two subnets of a mainnet-sized merge,
/// so that the merged subnet hosts about 100k canisters, like the largest
/// subnets of the ICP mainnet.
const MAINNET_SIZED_CANISTERS_PER_SUBNET: u64 = 50_000;

/// The files of every canister of a mainnet-sized merge, with their sizes: four
/// small files of a single chunk and a memory of five chunks, so that the
/// merged state is about 500 GiB, like the largest states of the ICP mainnet.
const MAINNET_SIZED_CANISTER_FILES: [(&str, u64); 5] = [
    ("canister.pbuf", 1_000),
    ("queues.pbuf", 100),
    ("software.wasm", 500_000),
    ("stable_memory.bin", 100_000),
    ("vmemory_0.bin", 5 * DEFAULT_CHUNK_SIZE as u64),
];

/// The maximum number of instructions an update call may take on an
/// application subnet (`MAX_INSTRUCTIONS_PER_MESSAGE` in
/// `rs/config/src/subnet_config.rs`). System subnets allow more.
const MAX_INSTRUCTIONS_PER_UPDATE_CALL: u64 = 40_000_000_000;

/// The registry version at which the registry canister gets the public keys of
/// the subnets of the tests, below the registry versions of the CUPs of the
/// merges, and above the registry versions PocketIC sets up its subnets at.
const KEYS_REGISTRY_VERSION: u64 = 90;

/// The registry version at which the destination subnet gets a new key in the
/// registry canister, as when a subnet is recovered with a new key, above the
/// registry versions of the CUPs of the merges.
const NEW_DESTINATION_KEY_REGISTRY_VERSION: u64 = 105;

/// The registry version at which the registry canister deletes the public keys
/// of the source subnets, as when they are deleted after their merges.
const SOURCE_KEYS_DELETED_REGISTRY_VERSION: u64 = 106;

fn private_key(seed: u8) -> PrivateKey {
    let mut bytes = [0; 32];
    bytes[31] = seed;
    PrivateKey::deserialize(&bytes).unwrap()
}

fn subnet_id(id: u64) -> Principal {
    PrincipalId::new_subnet_test_id(id).0
}

/// The registry key of the public key of `subnet_id`.
fn public_key_registry_key(subnet_id: Principal) -> String {
    make_crypto_threshold_signing_pubkey_key(SubnetId::from(PrincipalId(subnet_id)))
}

/// The registry value of the public key of `key`.
fn public_key_registry_value(key: &PrivateKey) -> Vec<u8> {
    PublicKeyProto {
        version: 0,
        algorithm: AlgorithmId::ThresBls12381 as i32,
        key_value: key.public_key().serialize().to_vec(),
        proof_data: None,
        timestamp: None,
    }
    .encode_to_vec()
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

/// A file of `size_bytes` at `path`, with its chunks.
fn file_with_chunks(path: String, size_bytes: u64) -> (FileInfo, Vec<ChunkInfo>) {
    let chunk_size = DEFAULT_CHUNK_SIZE as u64;
    let chunks: Vec<_> = (0..size_bytes.div_ceil(chunk_size))
        .map(|index| {
            let offset = index * chunk_size;
            // Any hash will do, as the canister does not see the chunks.
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&index.to_be_bytes());
            ChunkInfo {
                // Set by `ManifestBuilder::append`.
                file_index: 0,
                size_bytes: chunk_size.min(size_bytes - offset) as u32,
                offset,
                hash,
            }
        })
        .collect();
    let mut hasher = file_hasher();
    (chunks.len() as u32).update_hash(&mut hasher);
    for chunk in &chunks {
        write_chunk_hash(&mut hasher, chunk, CURRENT_STATE_SYNC_VERSION);
    }
    let file = FileInfo {
        relative_path: PathBuf::from(path),
        size_bytes,
        hash: hasher.finish(),
    };
    (file, chunks)
}

/// A manifest of a mainnet-sized state, with the canisters of the given IDs,
/// each with `MAINNET_SIZED_CANISTER_FILES`, and with `system_metadata` as its
/// system metadata.
fn mainnet_sized_manifest(canister_ids: Range<u64>, system_metadata: &[u8]) -> Manifest {
    let mut builder = ManifestBuilder::new(CURRENT_STATE_SYNC_VERSION);
    for canister_id in canister_ids {
        for (name, size_bytes) in MAINNET_SIZED_CANISTER_FILES {
            // Named like the directories of canisters in checkpoints, i.e. by
            // the hex encoding of the canister ID, in the order of their names.
            let path = format!("canister_states/{canister_id:016x}0101/{name}");
            let (file, chunks) = file_with_chunks(path, size_bytes);
            builder.append(&file, &chunks);
        }
    }
    builder.append_single_chunk_file("system_metadata.pbuf", system_metadata);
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

/// The keys of the subnets, which the tests add to the registry canister, see
/// `Keys::registry_mutations`.
struct Keys {
    /// The key of the source subnets `subnet_id(1)` and `subnet_id(3)`.
    source: PrivateKey,
    /// The key of the destination subnet `subnet_id(2)`, up to
    /// `NEW_DESTINATION_KEY_REGISTRY_VERSION`.
    destination: PrivateKey,
    /// The key of the destination subnet from
    /// `NEW_DESTINATION_KEY_REGISTRY_VERSION` on.
    new_destination: PrivateKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            source: private_key(1),
            destination: private_key(2),
            new_destination: private_key(3),
        }
    }

    /// The mutations of the registry canister at `version`, so that it holds
    /// the keys of the subnets from `KEYS_REGISTRY_VERSION` on, a new key of the
    /// destination subnet from `NEW_DESTINATION_KEY_REGISTRY_VERSION` on, and
    /// the keys of the source subnets until
    /// `SOURCE_KEYS_DELETED_REGISTRY_VERSION`. The other versions change a key
    /// of their own, as every registry version changes something.
    fn registry_mutations(&self, version: u64) -> Vec<RegistryMutation> {
        let source_subnet_ids = [subnet_id(1), subnet_id(3)];
        let destination_key = public_key_registry_key(subnet_id(2));
        match version {
            KEYS_REGISTRY_VERSION => source_subnet_ids
                .iter()
                .map(|subnet_id| {
                    insert(
                        public_key_registry_key(*subnet_id),
                        public_key_registry_value(&self.source),
                    )
                })
                .chain([insert(
                    &destination_key,
                    public_key_registry_value(&self.destination),
                )])
                .collect(),
            NEW_DESTINATION_KEY_REGISTRY_VERSION => vec![update(
                &destination_key,
                public_key_registry_value(&self.new_destination),
            )],
            SOURCE_KEYS_DELETED_REGISTRY_VERSION => source_subnet_ids
                .iter()
                .map(|subnet_id| delete(public_key_registry_key(*subnet_id)))
                .collect(),
            _ => vec![upsert(
                "subnet_merging_canister_test",
                version.to_be_bytes(),
            )],
        }
    }
}

impl Submission {
    /// A valid merge. The registry no longer holds the key of its source
    /// subnet, and holds a new key of its destination subnet, so the CUPs of
    /// the two subnets verify only against the keys the registry held at their
    /// registry versions.
    fn new(keys: &Keys) -> Self {
        let source_manifest = manifest(&[
            ("canister_states/00000000001000000101/canister.pbuf", b"c2"),
            ("system_metadata.pbuf", b"source"),
        ]);
        let destination_manifest = manifest(&[
            ("canister_states/00000000000000010101/canister.pbuf", b"c1"),
            ("system_metadata.pbuf", b"destination"),
        ]);
        Self::with_manifests(keys, subnet_id(1), &source_manifest, &destination_manifest)
    }

    /// Like `new`, but of `source_subnet_id`, for mainnet-sized states with
    /// the canisters of the given IDs.
    fn mainnet_sized(
        keys: &Keys,
        source_subnet_id: Principal,
        source_canister_ids: Range<u64>,
        destination_canister_ids: Range<u64>,
    ) -> Self {
        let source_manifest = mainnet_sized_manifest(source_canister_ids, b"source");
        let destination_manifest = mainnet_sized_manifest(destination_canister_ids, b"destination");
        Self::with_manifests(
            keys,
            source_subnet_id,
            &source_manifest,
            &destination_manifest,
        )
    }

    /// Like `new`, but of `source_subnet_id`, for states with the given
    /// manifests.
    fn with_manifests(
        keys: &Keys,
        source_subnet_id: Principal,
        source_manifest: &Manifest,
        destination_manifest: &Manifest,
    ) -> Self {
        let destination_subnet_id = subnet_id(2);
        let merged_manifest = merge_manifests(destination_manifest, source_manifest).unwrap();
        let expected = Merge {
            source_cup: CupInfo {
                subnet_id: source_subnet_id,
                height: 1_000,
                time_nanos: 10,
                registry_version: 100,
                state_hash: manifest_hash(source_manifest).to_vec(),
            },
            destination_cup: CupInfo {
                subnet_id: destination_subnet_id,
                height: 2_000,
                time_nanos: 20,
                registry_version: 101,
                state_hash: manifest_hash(destination_manifest).to_vec(),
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
                Artifact::SourceCup,
                cup(&expected.source_cup, Some(&keys.source)),
            ),
            (Artifact::SourceManifest, encode_manifest(source_manifest)),
            (
                Artifact::DestinationCup,
                cup(&expected.destination_cup, Some(&keys.destination)),
            ),
            (
                Artifact::DestinationManifest,
                encode_manifest(destination_manifest),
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
    /// Installs the subnet merging canister on an application subnet, next to
    /// an NNS subnet with the registry canister, which then gets the keys of
    /// `keys` (see `Keys::registry_mutations`).
    fn new(keys: &Keys) -> Self {
        let pic = PocketIcBuilder::new()
            .with_icp_features(IcpFeatures {
                registry: Some(IcpFeaturesConfig::DefaultConfig),
                ..Default::default()
            })
            .with_application_subnet()
            .build();
        let controller = Principal::self_authenticating(b"controller");
        let uploader = Principal::self_authenticating(b"uploader");

        let first_version = latest_registry_version(&pic) + 1;
        assert!(
            first_version <= KEYS_REGISTRY_VERSION,
            "PocketIC set up the registry at version {}, not below KEYS_REGISTRY_VERSION",
            first_version - 1
        );
        for version in first_version..=SOURCE_KEYS_DELETED_REGISTRY_VERSION {
            mutate_registry(&pic, keys.registry_mutations(version));
            assert_eq!(latest_registry_version(&pic), version);
        }

        let application_subnet = pic.topology().get_app_subnets()[0];
        let canister_id = pic.create_canister_on_subnet(Some(controller), None, application_subnet);
        pic.add_cycles(canister_id, 100_000_000_000_000);
        let init_args = InitArgs {
            whitelist: vec![uploader],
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
        self.upload_in_chunks(artifacts, CHUNK_SIZE);
    }

    fn upload_in_chunks(&self, artifacts: &[(Artifact, Vec<u8>)], chunk_size: usize) {
        for (artifact, bytes) in artifacts {
            for (index, chunk) in bytes.chunks(chunk_size).enumerate() {
                self.append_chunk(
                    self.uploader,
                    &AppendChunkArgs {
                        artifact: *artifact,
                        offset: (index * chunk_size) as u64,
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

    /// The steps of `submit_merge`, each with the number of instructions of the
    /// message it ran in, as logged by the canister.
    fn submit_merge_steps(&self) -> Vec<(String, u64)> {
        let logs = self
            .pic
            .fetch_canister_logs(self.canister_id, self.controller)
            .unwrap();
        logs.iter()
            .filter_map(|record| {
                let message = String::from_utf8_lossy(&record.content);
                let (step, instructions) = message
                    .strip_prefix("submit_merge: ")?
                    .strip_suffix(" instructions.")?
                    .rsplit_once(" took ")?;
                Some((step.to_string(), instructions.parse().ok()?))
            })
            .collect()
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

fn latest_registry_version(pic: &PocketIc) -> u64 {
    let reply = pic
        .query_call(
            REGISTRY_CANISTER_ID.get().0,
            Principal::anonymous(),
            "get_latest_version",
            vec![],
        )
        .unwrap();
    deserialize_get_latest_version_response(reply).unwrap()
}

/// Applies `mutations` to the registry canister, as the governance canister.
fn mutate_registry(pic: &PocketIc, mutations: Vec<RegistryMutation>) {
    let request = RegistryAtomicMutateRequest {
        mutations,
        preconditions: vec![],
    };
    let reply = pic
        .update_call(
            REGISTRY_CANISTER_ID.get().0,
            GOVERNANCE_CANISTER_ID.get().0,
            "atomic_mutate",
            request.encode_to_vec(),
        )
        .unwrap();
    deserialize_atomic_mutate_response(reply).unwrap();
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
fn rejects_merges_whose_artifacts_change_during_the_validation() {
    let keys = Keys::new();
    let setup = Setup::new(&keys);
    // Large enough for the validation to take more instructions (about 5B) than
    // a round may (4B), i.e. several rounds.
    let canisters = MAINNET_SIZED_CANISTERS_PER_SUBNET / 5;
    let merge =
        Submission::mainnet_sized(&keys, subnet_id(1), canisters..2 * canisters, 0..canisters);
    setup.upload_in_chunks(&merge.artifacts, MAINNET_SIZED_CHUNK_SIZE);

    // The artifacts are discarded after the first round of the validation.
    let submission = setup
        .pic
        .submit_call(
            setup.canister_id,
            setup.uploader,
            "submit_merge",
            Encode!(&SubmitMergeArgs {
                source_subnet_id: merge.source_subnet_id,
                destination_subnet_id: merge.destination_subnet_id,
            })
            .unwrap(),
        )
        .unwrap();
    setup.pic.tick();
    setup.clear_staged();
    let err = setup.pic.await_call(submission).unwrap_err().reject_message;
    assert!(
        err.contains("The staged artifacts changed during the validation."),
        "{err}"
    );
    assert_eq!(setup.merge(merge.source_subnet_id), None);

    // Submitting them anew succeeds.
    setup.upload_in_chunks(&merge.artifacts, MAINNET_SIZED_CHUNK_SIZE);
    setup.submit(&merge).unwrap();
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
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
    let destination_cup = &valid.expected.destination_cup;
    let merged_cup = &valid.expected.merged_cup;

    // The merged manifest with an extra `/` in the path of its first file,
    // which `Manifest` (comparing paths component by component) considers equal
    // to the merged manifest, although its encoding, and thus its root hash,
    // differs.
    let merged_manifest =
        ic_state_manifest::decode_manifest(&artifact(Artifact::MergedManifest)).unwrap();
    let mut file_table = merged_manifest.file_table.clone();
    let path = file_table[0].relative_path.to_str().unwrap().to_string();
    assert!(path.starts_with("canister_states/"), "{path}");
    file_table[0].relative_path = PathBuf::from(path.replacen('/', "//", 1));
    let respelled_merged_manifest = Manifest::new(
        merged_manifest.version,
        file_table,
        merged_manifest.chunk_table.clone(),
    );
    assert_eq!(respelled_merged_manifest, merged_manifest);
    assert_ne!(
        manifest_hash(&respelled_merged_manifest),
        manifest_hash(&merged_manifest)
    );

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
            "a subnet whose key the registry does not hold",
            Submission {
                source_subnet_id: subnet_id(4),
                ..valid.clone()
            },
            "the registry holds no public key of the subnet",
        ),
        (
            "a CUP of a registry version before the registry held the key of the subnet",
            valid.clone().with(
                Artifact::SourceCup,
                cup(
                    &CupInfo {
                        registry_version: KEYS_REGISTRY_VERSION - 1,
                        ..source_cup.clone()
                    },
                    Some(&keys.source),
                ),
            ),
            "the registry holds no public key of the subnet",
        ),
        (
            "a CUP of the destination subnet as the CUP of the source subnet",
            valid
                .clone()
                .with(Artifact::SourceCup, artifact(Artifact::DestinationCup)),
            "the signature of the CUP is invalid",
        ),
        (
            "a CUP signed with a key the subnet got after the registry version of the CUP",
            valid.clone().with(
                Artifact::DestinationCup,
                cup(destination_cup, Some(&keys.new_destination)),
            ),
            "the signature of the CUP is invalid",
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
            "a merged manifest with a respelled path",
            valid
                .clone()
                .with(
                    Artifact::MergedCup,
                    cup(
                        &CupInfo {
                            state_hash: manifest_hash(&respelled_merged_manifest).to_vec(),
                            ..merged_cup.clone()
                        },
                        None,
                    ),
                )
                .with(
                    Artifact::MergedManifest,
                    encode_manifest(&respelled_merged_manifest),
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

#[test]
fn records_mainnet_sized_merges_within_the_instruction_limit() {
    let keys = Keys::new();
    let setup = Setup::new(&keys);
    let canisters = MAINNET_SIZED_CANISTERS_PER_SUBNET;
    let merge =
        Submission::mainnet_sized(&keys, subnet_id(1), canisters..2 * canisters, 0..canisters);
    for (artifact, bytes) in &merge.artifacts {
        println!("{artifact:?}: {} bytes", bytes.len());
    }

    setup.upload_in_chunks(&merge.artifacts, MAINNET_SIZED_CHUNK_SIZE);
    setup.submit(&merge).unwrap();
    assert_eq!(
        setup.merge(merge.source_subnet_id),
        Some(merge.expected.clone())
    );

    // `submit_merge` takes more instructions than a single message may, but
    // none of the messages of its steps does.
    let steps = setup.submit_merge_steps();
    for (step, instructions) in &steps {
        println!(
            "{step}: {instructions} instructions, {:.1}% of the limit of an update call on an \
             application subnet",
            100.0 * *instructions as f64 / MAX_INSTRUCTIONS_PER_UPDATE_CALL as f64
        );
        assert!(
            *instructions <= MAX_INSTRUCTIONS_PER_UPDATE_CALL,
            "{step} took {instructions} instructions, more than the limit of \
             {MAX_INSTRUCTIONS_PER_UPDATE_CALL}"
        );
    }
    let total: u64 = steps.iter().map(|(_, instructions)| instructions).sum();
    println!(
        "submit_merge took {total} instructions in {} messages",
        steps.len()
    );

    // The merge stays recorded across upgrades.
    setup.upgrade();
    assert_eq!(
        setup.merge(merge.source_subnet_id),
        Some(merge.expected.clone())
    );

    // A merge of another subnet into the same subnet is recorded as well.
    let next_merge = Submission::mainnet_sized(
        &keys,
        subnet_id(3),
        2 * canisters..3 * canisters,
        0..canisters,
    );
    setup.upload_in_chunks(&next_merge.artifacts, MAINNET_SIZED_CHUNK_SIZE);
    setup.submit(&next_merge).unwrap();
    assert_eq!(
        setup.merge(next_merge.source_subnet_id),
        Some(next_merge.expected)
    );
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
}
