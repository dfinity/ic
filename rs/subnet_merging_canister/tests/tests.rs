//! Integration tests of the subnet merging canister, with the artifacts of
//! merges (CUPs and manifests) produced by the tests themselves, signed with
//! keys of the tests, which the tests add to the registry canister.

use candid::{CandidType, Decode, Encode, Principal};
use ic_base_types::{PrincipalId, SubnetId};
use ic_nns_constants::{GOVERNANCE_CANISTER_ID, REGISTRY_CANISTER_ID};
use ic_protobuf::registry::crypto::v1::{AlgorithmId, PublicKey as PublicKeyProto};
use ic_protobuf::registry::subnet::v1::{
    CatchUpPackageContents, GenesisArgs, InitialNiDkgTranscriptRecord, RecoveryArgs, SubnetRecord,
    catch_up_package_contents::CupType,
};
use ic_protobuf::types::v1 as pb;
use ic_registry_keys::{
    make_catch_up_package_contents_key, make_crypto_threshold_signing_pubkey_key,
    make_subnet_record_key,
};
use ic_registry_transport::{
    delete, deserialize_atomic_mutate_response, deserialize_get_latest_version_response, insert,
    pb::v1::{
        HighCapacityRegistryGetValueResponse, RegistryAtomicMutateRequest, RegistryGetValueRequest,
        RegistryMutation, high_capacity_registry_get_value_response::Content,
    },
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
use std::collections::BTreeMap;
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

/// The maximum number of instructions a step of `submit_merge` may take on an
/// application subnet (system subnets allow more): the limit of a message
/// (`MAX_INSTRUCTIONS_PER_MESSAGE` in `rs/config/src/subnet_config.rs`) less
/// the 5% that a callback leaves for its cleanup.
const MAX_INSTRUCTIONS_PER_STEP: u64 = 38_000_000_000;

/// The registry version at which the registry canister gets the records of the
/// subnets of the tests (their public keys, subnet records and CUP contents),
/// above the registry versions PocketIC sets up its own subnets at.
const SUBNETS_REGISTRY_VERSION: u64 = 90;

/// The registry version from which on the subnets of the tests halt at their
/// next CUP, below the registry versions of the CUPs of the merges.
const HALT_REGISTRY_VERSION: u64 = 95;

/// The registry version at which the destination subnet gets a new key in the
/// registry canister, as when a subnet is recovered with a new key.
const NEW_DESTINATION_KEY_REGISTRY_VERSION: u64 = 105;

/// The registry version of the CUP of the source subnet of `Submission::new`.
/// The other registry versions of the merge follow it, see `Submission`.
const MERGE_REGISTRY_VERSION: u64 = 100;

/// The size of the DKG transcript of CUP contents that the registry canister
/// holds in several chunks, which it does for values above about 1.3 MB, and
/// which still fit into an ingress message to the NNS subnet (3.5 MB).
const CHUNKED_CUP_CONTENTS_TRANSCRIPT_SIZE: usize = 2_500_000;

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

/// The registry key of the subnet record of `subnet_id`.
fn subnet_record_registry_key(subnet_id: Principal) -> String {
    make_subnet_record_key(SubnetId::from(PrincipalId(subnet_id)))
}

/// The registry key of the CUP contents of `subnet_id`.
fn cup_contents_registry_key(subnet_id: Principal) -> String {
    make_catch_up_package_contents_key(SubnetId::from(PrincipalId(subnet_id)))
}

/// The registry value of a subnet record, which makes the subnet halt at its
/// next CUP if `halt_at_cup_height` is set.
fn subnet_record_registry_value(halt_at_cup_height: bool) -> Vec<u8> {
    SubnetRecord {
        halt_at_cup_height,
        ..Default::default()
    }
    .encode_to_vec()
}

/// The registry value of the CUP contents of a subnet: the genesis CUP if
/// `recovery` is `None`, and otherwise the CUP the subnet is recovered from,
/// with the height, time and state hash of `recovery`. Its high-threshold DKG
/// transcript is of `transcript_size` bytes.
fn cup_contents_registry_value(recovery: Option<&CupInfo>, transcript_size: usize) -> Vec<u8> {
    let cup_type = match recovery {
        None => CupType::Genesis(GenesisArgs {}),
        Some(cup) => CupType::Recovery(RecoveryArgs {
            height: cup.height,
            time: cup.time_nanos,
            state_hash: cup.state_hash.clone(),
        }),
    };
    CatchUpPackageContents {
        cup_type: Some(cup_type),
        initial_ni_dkg_transcript_high_threshold: Some(InitialNiDkgTranscriptRecord {
            internal_csp_transcript: vec![1; transcript_size],
            ..Default::default()
        }),
        ..Default::default()
    }
    .encode_to_vec()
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
            CryptoHashOfState::from(CryptoHash::from(info.state_hash.clone())),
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

/// The artifacts of a merge and the registry versions it is submitted with, and
/// the merge the canister is expected to record for it.
///
/// The registry versions of a merge are consecutive: the CUP of the source
/// subnet, the CUP of the destination subnet, the recovery of the destination
/// subnet from the merged state (`merged_registry_version`) and the deletion of
/// the source subnet (`source_deletion_registry_version`), which
/// `TestRegistry::with_merge` adds to the registry.
#[derive(Clone)]
struct Submission {
    source_subnet_id: Principal,
    destination_subnet_id: Principal,
    merged_registry_version: u64,
    source_deletion_registry_version: u64,
    artifacts: Vec<(Artifact, Vec<u8>)>,
    expected: Merge,
}

/// The keys of the subnets, which `TestRegistry` adds to the registry canister.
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

    /// The key of the destination subnet at registry version `version`.
    fn destination_at(&self, version: u64) -> &PrivateKey {
        if version < NEW_DESTINATION_KEY_REGISTRY_VERSION {
            &self.destination
        } else {
            &self.new_destination
        }
    }
}

/// The mutations that the tests apply to the registry canister, by registry
/// version.
struct TestRegistry {
    mutations: BTreeMap<u64, Vec<RegistryMutation>>,
}

impl TestRegistry {
    /// A registry with the source subnets `subnet_id(1)` and `subnet_id(3)` and
    /// the destination subnet `subnet_id(2)` from `SUBNETS_REGISTRY_VERSION` on,
    /// which halt at their next CUP from `HALT_REGISTRY_VERSION` on, with the
    /// keys of `keys`.
    ///
    /// The subnets are not in the subnet list, so that the registry canister
    /// does not check the invariants of subnets for them (e.g. that they have
    /// nodes).
    fn new(keys: &Keys) -> Self {
        let mut registry = Self {
            mutations: BTreeMap::new(),
        };
        for (subnet_id, key) in [
            (subnet_id(1), &keys.source),
            (subnet_id(2), &keys.destination),
            (subnet_id(3), &keys.source),
        ] {
            registry.add(
                SUBNETS_REGISTRY_VERSION,
                [
                    insert(
                        public_key_registry_key(subnet_id),
                        public_key_registry_value(key),
                    ),
                    insert(
                        subnet_record_registry_key(subnet_id),
                        subnet_record_registry_value(false),
                    ),
                    insert(
                        cup_contents_registry_key(subnet_id),
                        cup_contents_registry_value(None, 0),
                    ),
                ],
            );
            registry.add(
                HALT_REGISTRY_VERSION,
                [update(
                    subnet_record_registry_key(subnet_id),
                    subnet_record_registry_value(true),
                )],
            );
        }
        registry.add(
            NEW_DESTINATION_KEY_REGISTRY_VERSION,
            [update(
                public_key_registry_key(subnet_id(2)),
                public_key_registry_value(&keys.new_destination),
            )],
        );
        registry
    }

    /// Adds the recovery of the destination subnet of `merge` from its merged
    /// CUP and the deletion of its source subnet.
    fn with_merge(self, merge: &Submission) -> Self {
        self.with_merge_of_transcript_size(merge, 0)
    }

    /// Like `with_merge`, with a DKG transcript of `transcript_size` bytes in
    /// the CUP contents the destination subnet is recovered from.
    fn with_merge_of_transcript_size(self, merge: &Submission, transcript_size: usize) -> Self {
        self.with_recovery_of_transcript_size(
            merge.destination_subnet_id,
            merge.merged_registry_version,
            &merge.expected.merged_cup,
            transcript_size,
        )
        .with_deletion(
            merge.source_subnet_id,
            merge.source_deletion_registry_version,
        )
    }

    /// Adds the recovery of `subnet_id` at registry version `version` from the
    /// CUP with the height, time and state hash of `cup`.
    fn with_recovery(self, subnet_id: Principal, version: u64, cup: &CupInfo) -> Self {
        self.with_recovery_of_transcript_size(subnet_id, version, cup, 0)
    }

    /// Like `with_recovery`, with a DKG transcript of `transcript_size` bytes
    /// in the CUP contents.
    fn with_recovery_of_transcript_size(
        mut self,
        subnet_id: Principal,
        version: u64,
        cup: &CupInfo,
        transcript_size: usize,
    ) -> Self {
        self.add(
            version,
            [update(
                cup_contents_registry_key(subnet_id),
                cup_contents_registry_value(Some(cup), transcript_size),
            )],
        );
        self
    }

    /// Adds the deletion of `subnet_id` at registry version `version`, which
    /// deletes its records, like `do_delete_subnet` of the registry canister.
    fn with_deletion(mut self, subnet_id: Principal, version: u64) -> Self {
        self.add(
            version,
            [
                delete(public_key_registry_key(subnet_id)),
                delete(subnet_record_registry_key(subnet_id)),
                delete(cup_contents_registry_key(subnet_id)),
            ],
        );
        self
    }

    fn add(&mut self, version: u64, mutations: impl IntoIterator<Item = RegistryMutation>) {
        self.mutations.entry(version).or_default().extend(mutations);
    }

    /// Applies the mutations to the registry canister of `pic`, each at its
    /// registry version, filling the registry versions in between with
    /// mutations of a key of their own.
    fn apply(&self, pic: &PocketIc) {
        let first_version = latest_registry_version(pic) + 1;
        let last_version = *self.mutations.keys().last().unwrap();
        assert!(
            first_version <= *self.mutations.keys().next().unwrap(),
            "PocketIC set up the registry at version {}, not below the versions of the tests",
            first_version - 1
        );
        for version in first_version..=last_version {
            let mutations = self.mutations.get(&version).cloned().unwrap_or_else(|| {
                vec![upsert(
                    "subnet_merging_canister_test",
                    version.to_be_bytes(),
                )]
            });
            mutate_registry(pic, mutations);
            assert_eq!(latest_registry_version(pic), version);
        }
    }
}

impl Submission {
    /// A valid merge of `subnet_id(1)` into `subnet_id(2)`, at registry versions
    /// from `MERGE_REGISTRY_VERSION` on. The registry no longer holds the key of
    /// its source subnet, which is deleted, and holds a new key of its
    /// destination subnet, so the CUPs of the two subnets verify only against
    /// the keys the registry held at their registry versions.
    fn new(keys: &Keys) -> Self {
        let source_manifest = manifest(&[
            ("canister_states/00000000001000000101/canister.pbuf", b"c2"),
            ("system_metadata.pbuf", b"source"),
        ]);
        let destination_manifest = manifest(&[
            ("canister_states/00000000000000010101/canister.pbuf", b"c1"),
            ("system_metadata.pbuf", b"destination"),
        ]);
        Self::with_manifests(
            keys,
            subnet_id(1),
            MERGE_REGISTRY_VERSION,
            &source_manifest,
            &destination_manifest,
        )
    }

    /// Like `new`, but of `source_subnet_id`, at registry versions from
    /// `registry_version` on, for mainnet-sized states with the canisters of
    /// the given IDs.
    fn mainnet_sized(
        keys: &Keys,
        source_subnet_id: Principal,
        registry_version: u64,
        source_canister_ids: Range<u64>,
        destination_canister_ids: Range<u64>,
    ) -> Self {
        let source_manifest = mainnet_sized_manifest(source_canister_ids, b"source");
        let destination_manifest = mainnet_sized_manifest(destination_canister_ids, b"destination");
        Self::with_manifests(
            keys,
            source_subnet_id,
            registry_version,
            &source_manifest,
            &destination_manifest,
        )
    }

    /// Like `new`, but of `source_subnet_id`, at registry versions from
    /// `registry_version` on, for states with the given manifests.
    fn with_manifests(
        keys: &Keys,
        source_subnet_id: Principal,
        registry_version: u64,
        source_manifest: &Manifest,
        destination_manifest: &Manifest,
    ) -> Self {
        let destination_subnet_id = subnet_id(2);
        let merged_manifest = merge_manifests(destination_manifest, source_manifest).unwrap();
        let merged_registry_version = registry_version + 2;
        let source_deletion_registry_version = registry_version + 3;
        let expected = Merge {
            source_cup: CupInfo {
                subnet_id: source_subnet_id,
                height: 1_000,
                time_nanos: 10,
                registry_version,
                state_hash: manifest_hash(source_manifest).to_vec(),
            },
            destination_cup: CupInfo {
                subnet_id: destination_subnet_id,
                height: 2_000,
                time_nanos: 20,
                registry_version: registry_version + 1,
                state_hash: manifest_hash(destination_manifest).to_vec(),
            },
            merged_cup: CupInfo {
                subnet_id: destination_subnet_id,
                height: 2_100,
                time_nanos: 30,
                registry_version: merged_registry_version,
                state_hash: manifest_hash(&merged_manifest).to_vec(),
            },
            source_deletion_registry_version,
        };
        let destination_key = keys.destination_at(expected.destination_cup.registry_version);
        let artifacts = vec![
            (
                Artifact::SourceCup,
                cup(&expected.source_cup, Some(&keys.source)),
            ),
            (Artifact::SourceManifest, encode_manifest(source_manifest)),
            (
                Artifact::DestinationCup,
                cup(&expected.destination_cup, Some(destination_key)),
            ),
            (
                Artifact::DestinationManifest,
                encode_manifest(destination_manifest),
            ),
            (Artifact::MergedManifest, encode_manifest(&merged_manifest)),
        ];
        Self {
            source_subnet_id,
            destination_subnet_id,
            merged_registry_version,
            source_deletion_registry_version,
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

    fn args(&self) -> SubmitMergeArgs {
        SubmitMergeArgs {
            source_subnet_id: self.source_subnet_id,
            destination_subnet_id: self.destination_subnet_id,
            merged_registry_version: self.merged_registry_version,
            source_deletion_registry_version: self.source_deletion_registry_version,
        }
    }
}

struct Setup {
    pic: PocketIc,
    canister_id: Principal,
    uploader: Principal,
    /// Another whitelisted principal.
    co_uploader: Principal,
    controller: Principal,
    init_args: InitArgs,
}

impl Setup {
    /// Installs the subnet merging canister on an application subnet, next to
    /// an NNS subnet with the registry canister, to which `registry` is
    /// applied.
    fn new(registry: &TestRegistry) -> Self {
        let pic = PocketIcBuilder::new()
            .with_icp_features(IcpFeatures {
                registry: Some(IcpFeaturesConfig::DefaultConfig),
                ..Default::default()
            })
            .with_application_subnet()
            .build();
        let controller = Principal::self_authenticating(b"controller");
        let uploader = Principal::self_authenticating(b"uploader");
        let co_uploader = Principal::self_authenticating(b"co-uploader");

        registry.apply(&pic);

        let application_subnet = pic.topology().get_app_subnets()[0];
        let canister_id = pic.create_canister_on_subnet(Some(controller), None, application_subnet);
        pic.add_cycles(canister_id, 100_000_000_000_000);
        let init_args = InitArgs {
            whitelist: vec![uploader, co_uploader],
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
            co_uploader,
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
        self.update(self.uploader, "submit_merge", &merge.args())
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

    /// The steps of `submit_merge` and the cumulative instruction count after each.
    fn submit_merge_steps(&self) -> Vec<(String, u64)> {
        let logs = self
            .pic
            .fetch_canister_logs(self.canister_id, self.controller)
            .unwrap();
        logs.iter()
            .filter_map(|record| {
                let message = String::from_utf8_lossy(&record.content);
                let measurement = message.strip_prefix("submit_merge: ")?;
                let (instructions, step) = measurement.split_once(" instructions after ").unwrap();
                Some((step.to_string(), instructions.parse().unwrap()))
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

/// The number of chunks in which the registry canister holds the value of `key`
/// at registry version `version`, or `None` if it holds the value inline.
fn registry_value_chunk_count(pic: &PocketIc, key: String, version: u64) -> Option<usize> {
    let request = RegistryGetValueRequest {
        version: Some(version),
        key: key.into_bytes(),
    };
    let reply = pic
        .query_call(
            REGISTRY_CANISTER_ID.get().0,
            Principal::anonymous(),
            "get_value",
            request.encode_to_vec(),
        )
        .unwrap();
    let response = HighCapacityRegistryGetValueResponse::decode(reply.as_slice()).unwrap();
    assert_eq!(response.error, None);
    match response.content.unwrap() {
        Content::LargeValueChunkKeys(keys) => Some(keys.chunk_content_sha256s.len()),
        _ => None,
    }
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
    let merge = Submission::new(&keys);
    let setup = Setup::new(&TestRegistry::new(&keys).with_merge(&merge));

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

    // The merge stays recorded across upgrades of the canister.
    setup.upgrade();
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
}

#[test]
fn records_a_merge_whose_cup_contents_the_registry_holds_in_chunks() {
    let keys = Keys::new();
    let merge = Submission::new(&keys);
    let registry = TestRegistry::new(&keys)
        .with_merge_of_transcript_size(&merge, CHUNKED_CUP_CONTENTS_TRANSCRIPT_SIZE);
    let setup = Setup::new(&registry);

    // The canister has to fetch the CUP contents the destination subnet was
    // recovered from in several chunks.
    let chunk_count = registry_value_chunk_count(
        &setup.pic,
        cup_contents_registry_key(merge.destination_subnet_id),
        merge.merged_registry_version,
    );
    assert!(
        chunk_count.is_some_and(|chunk_count| chunk_count > 1),
        "the registry canister holds the CUP contents in {chunk_count:?} chunks"
    );

    setup.upload_and_submit(&merge).unwrap();
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
}

#[test]
fn only_whitelisted_principals_can_upload_and_submit() {
    let keys = Keys::new();
    let merge = Submission::new(&keys);
    let setup = Setup::new(&TestRegistry::new(&keys).with_merge(&merge));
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
        .update(stranger, "submit_merge", &merge.args())
        .unwrap_err()
        .reject_message;
    assert!(err.contains("is not whitelisted"), "{err}");
    assert_eq!(setup.merge(merge.source_subnet_id), None);
}

#[test]
fn chunks_must_be_appended_in_order() {
    let keys = Keys::new();
    let setup = Setup::new(&TestRegistry::new(&keys));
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
fn whitelisted_principals_share_the_staged_artifacts() {
    let keys = Keys::new();
    let merge = Submission::new(&keys);
    let setup = Setup::new(&TestRegistry::new(&keys).with_merge(&merge));

    // `uploader` stages the first chunk of each artifact, `co_uploader` the
    // rest, and `co_uploader` submits the merge.
    for (artifact, bytes) in &merge.artifacts {
        let (first, rest) = bytes.split_at(bytes.len() / 2);
        for (sender, offset, chunk) in [
            (setup.uploader, 0, first),
            (setup.co_uploader, first.len(), rest),
        ] {
            setup
                .append_chunk(
                    sender,
                    &AppendChunkArgs {
                        artifact: *artifact,
                        offset: offset as u64,
                        chunk: chunk.to_vec(),
                    },
                )
                .unwrap();
        }
    }
    setup
        .update(setup.co_uploader, "submit_merge", &merge.args())
        .unwrap();
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
    assert_eq!(setup.staged_sizes(), vec![]);
}

#[test]
fn rejects_staging_and_submitting_during_the_validation() {
    let keys = Keys::new();
    // Large enough for the validation to take more instructions (about 5B) than
    // a round may (4B), i.e. several rounds.
    let canisters = MAINNET_SIZED_CANISTERS_PER_SUBNET / 5;
    let merge = Submission::mainnet_sized(
        &keys,
        subnet_id(1),
        MERGE_REGISTRY_VERSION,
        canisters..2 * canisters,
        0..canisters,
    );
    let setup = Setup::new(&TestRegistry::new(&keys).with_merge(&merge));
    setup.upload_in_chunks(&merge.artifacts, MAINNET_SIZED_CHUNK_SIZE);
    let staged_sizes = setup.staged_sizes();
    let (_, source_cup_size) = staged_sizes
        .iter()
        .find(|(artifact, _)| *artifact == Artifact::SourceCup)
        .unwrap();

    let submission = setup
        .pic
        .submit_call(
            setup.canister_id,
            setup.uploader,
            "submit_merge",
            Encode!(&merge.args()).unwrap(),
        )
        .unwrap();
    setup.pic.tick();

    // After the first round of the validation, no whitelisted principal can
    // change the staged artifacts or submit another merge.
    let append_chunk = AppendChunkArgs {
        artifact: Artifact::SourceCup,
        offset: *source_cup_size,
        chunk: vec![1],
    };
    for sender in [setup.uploader, setup.co_uploader] {
        for (method, result) in [
            (
                "append_chunk",
                setup.update(sender, "append_chunk", &append_chunk),
            ),
            ("clear_staged", setup.update(sender, "clear_staged", &())),
            (
                "submit_merge",
                setup.update(sender, "submit_merge", &merge.args()),
            ),
        ] {
            let err = result.unwrap_err().reject_message;
            assert!(
                err.contains("A merge is being submitted."),
                "{method}: {err}"
            );
        }
    }
    assert_eq!(setup.staged_sizes(), staged_sizes);

    // The validation completes and records the merge.
    setup.pic.await_call(submission).unwrap();
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
    assert_eq!(setup.staged_sizes(), vec![]);
}

#[test]
fn rejects_invalid_merges() {
    let keys = Keys::new();
    let valid = Submission::new(&keys);
    let other_key = private_key(4);
    let other_state_hash = manifest_hash(&manifest(&[("system_metadata.pbuf", b"other")])).to_vec();
    let source_cup = &valid.expected.source_cup;
    let destination_cup = &valid.expected.destination_cup;
    let merged_cup = &valid.expected.merged_cup;

    // Besides the valid merge, the registry holds a later recovery of its
    // destination subnet to another state, and a recovery of `subnet_id(3)`
    // after the registry version of the CUP of the source subnet, before
    // `subnet_id(3)` is deleted.
    let later_recovery_version = valid.source_deletion_registry_version + 1;
    let later_recovery = CupInfo {
        height: merged_cup.height + 100,
        time_nanos: merged_cup.time_nanos + 10,
        state_hash: other_state_hash.clone(),
        ..merged_cup.clone()
    };
    let recovered_source_deletion_version = later_recovery_version + 2;
    let registry = TestRegistry::new(&keys)
        .with_merge(&valid)
        .with_recovery(
            valid.destination_subnet_id,
            later_recovery_version,
            &later_recovery,
        )
        .with_recovery(subnet_id(3), later_recovery_version, &later_recovery)
        .with_deletion(subnet_id(3), recovered_source_deletion_version);
    let setup = Setup::new(&registry);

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

    let merged_root_hash_mismatch = format!(
        "merged CUP of subnet {}: manifest: manifest root hash mismatch",
        valid.destination_subnet_id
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
                        registry_version: SUBNETS_REGISTRY_VERSION - 1,
                        ..source_cup.clone()
                    },
                    Some(&keys.source),
                ),
            ),
            "the registry holds no public key of the subnet",
        ),
        (
            "a CUP of a registry version at which the subnet does not halt at its next CUP",
            valid.clone().with(
                Artifact::SourceCup,
                cup(
                    &CupInfo {
                        registry_version: HALT_REGISTRY_VERSION - 1,
                        ..source_cup.clone()
                    },
                    Some(&keys.source),
                ),
            ),
            "the subnet does not halt at its CUP",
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
            valid.clone().with(
                Artifact::MergedManifest,
                encode_manifest(&destination_manifest),
            ),
            "the merged manifest is not the result of merging",
        ),
        (
            "a merged manifest with a respelled path",
            valid.clone().with(
                Artifact::MergedManifest,
                encode_manifest(&respelled_merged_manifest),
            ),
            "the merged manifest is not the result of merging",
        ),
        (
            "a merged registry version at which the destination subnet was not recovered",
            Submission {
                merged_registry_version: valid.merged_registry_version + 1,
                ..valid.clone()
            },
            "were not changed at the merged registry version",
        ),
        (
            "a merged registry version not above the CUP of the destination subnet",
            Submission {
                merged_registry_version: destination_cup.registry_version,
                ..valid.clone()
            },
            "the merged registry version 101 is not above",
        ),
        (
            "a destination subnet recovered from another CUP after halting",
            Submission {
                merged_registry_version: later_recovery_version,
                ..valid.clone()
            },
            "were changed at version 102, not before the registry version 101 of its CUP",
        ),
        (
            "a destination subnet recovered at the registry version of its CUP",
            Submission {
                merged_registry_version: later_recovery_version,
                ..valid.clone()
            }
            .with(
                Artifact::DestinationCup,
                cup(
                    &CupInfo {
                        registry_version: valid.merged_registry_version,
                        ..destination_cup.clone()
                    },
                    Some(&keys.destination),
                ),
            ),
            "were changed at version 102, not before the registry version 102 of its CUP",
        ),
        (
            "a recovery of the destination subnet to another state",
            Submission {
                merged_registry_version: later_recovery_version,
                ..valid.clone()
            }
            .with(
                Artifact::DestinationCup,
                cup(
                    &CupInfo {
                        registry_version: later_recovery_version - 1,
                        ..destination_cup.clone()
                    },
                    Some(&keys.destination),
                ),
            ),
            merged_root_hash_mismatch.as_str(),
        ),
        (
            "a merged CUP below the CUP of the destination subnet",
            valid.clone().with(
                Artifact::DestinationCup,
                cup(
                    &CupInfo {
                        height: merged_cup.height,
                        ..destination_cup.clone()
                    },
                    Some(&keys.destination),
                ),
            ),
            "not above the height 2100 of the CUP of the destination subnet",
        ),
        (
            "a merged CUP before the CUP of the source subnet",
            valid.clone().with(
                Artifact::SourceCup,
                cup(
                    &CupInfo {
                        time_nanos: merged_cup.time_nanos,
                        ..source_cup.clone()
                    },
                    Some(&keys.source),
                ),
            ),
            "of the CUP of the source subnet",
        ),
        (
            "a deletion registry version before the source subnet was deleted",
            Submission {
                source_deletion_registry_version: valid.source_deletion_registry_version - 1,
                ..valid.clone()
            },
            "the registry holds its CUP contents",
        ),
        (
            "a deletion registry version after the source subnet was deleted",
            Submission {
                source_deletion_registry_version: valid.source_deletion_registry_version + 1,
                ..valid.clone()
            },
            "the registry holds no CUP contents of the subnet",
        ),
        (
            "a deletion registry version not above the CUP of the source subnet",
            Submission {
                source_deletion_registry_version: source_cup.registry_version,
                ..valid.clone()
            },
            "the deletion registry version 100 is not above",
        ),
        (
            "a source subnet recovered after halting",
            Submission {
                source_subnet_id: subnet_id(3),
                source_deletion_registry_version: recovered_source_deletion_version,
                ..valid.clone()
            },
            "were changed at version 104, not before the registry version 100 of its CUP",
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
    let canisters = MAINNET_SIZED_CANISTERS_PER_SUBNET;
    let merge = Submission::mainnet_sized(
        &keys,
        subnet_id(1),
        MERGE_REGISTRY_VERSION,
        canisters..2 * canisters,
        0..canisters,
    );
    // A merge of another subnet into the same subnet, after the destination
    // subnet got a new key.
    let next_merge = Submission::mainnet_sized(
        &keys,
        subnet_id(3),
        NEW_DESTINATION_KEY_REGISTRY_VERSION + 1,
        2 * canisters..3 * canisters,
        0..canisters,
    );
    let setup = Setup::new(
        &TestRegistry::new(&keys)
            .with_merge(&merge)
            .with_merge(&next_merge),
    );
    for (artifact, bytes) in &merge.artifacts {
        println!("{artifact:?}: {} bytes", bytes.len());
    }

    setup.upload_in_chunks(&merge.artifacts, MAINNET_SIZED_CHUNK_SIZE);
    setup.submit(&merge).unwrap();
    assert_eq!(
        setup.merge(merge.source_subnet_id),
        Some(merge.expected.clone())
    );

    let steps = setup.submit_merge_steps();
    assert_eq!(
        steps
            .iter()
            .map(|(step, _)| step.as_str())
            .collect::<Vec<_>>(),
        [
            "checking the CUPs against the registry",
            "validating the manifest of the source subnet",
            "validating the manifest of the destination subnet",
            "merging the manifests",
            "checking the merged manifest and recording the merge",
        ],
    );
    // The registry step includes several callbacks. Its cost bounds the cost
    // of each of those messages individually.
    let mut total = 0;
    for (step, cumulative) in &steps {
        let instructions = cumulative
            .checked_sub(total)
            .expect("instruction count decreased");
        total = *cumulative;
        println!(
            "{step}: {instructions} instructions, {:.1}% of the limit of a step on an \
             application subnet",
            100.0 * instructions as f64 / MAX_INSTRUCTIONS_PER_STEP as f64
        );
        assert!(
            instructions <= MAX_INSTRUCTIONS_PER_STEP,
            "{step} took {instructions} instructions, more than the limit of \
             {MAX_INSTRUCTIONS_PER_STEP}"
        );
    }
    println!(
        "submit_merge took {total} instructions across {} validation steps",
        steps.len()
    );

    // The merge stays recorded across upgrades of the canister.
    setup.upgrade();
    assert_eq!(
        setup.merge(merge.source_subnet_id),
        Some(merge.expected.clone())
    );

    // A merge of another subnet into the same subnet is recorded as well.
    setup.upload_in_chunks(&next_merge.artifacts, MAINNET_SIZED_CHUNK_SIZE);
    setup.submit(&next_merge).unwrap();
    assert_eq!(
        setup.merge(next_merge.source_subnet_id),
        Some(next_merge.expected)
    );
    assert_eq!(setup.merge(merge.source_subnet_id), Some(merge.expected));
}
