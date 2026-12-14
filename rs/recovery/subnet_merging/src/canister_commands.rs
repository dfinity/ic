//! The commands downloading the artifacts of a subnet merge, and the registry
//! versions the merge is submitted with, from the recovery directory of the
//! `merge` command on a node, uploading the artifacts to the subnet merging
//! canister (`rs/subnet_merging_canister`) and submitting the merge to it, so
//! that the canister records the merge (see the README of the canister).
//!
//! Calls are signed with the key in a PEM file or with an HSM, selected by the
//! same arguments as for `ic-admin`, except that the PIN of the HSM is asked
//! for if it is not given.

use crate::layout::{Layout, SubmitMergeRegistryVersions};

use candid::{Decode, Encode, Principal};
use clap::Args;
use ic_agent::{
    Agent, Identity, Signature,
    agent::EnvelopeContent,
    identity::{BasicIdentity, Delegation, Prime256v1Identity, Secp256k1Identity},
};
use ic_base_types::SubnetId;
use ic_crypto_utils_threshold_sig_der::{parse_threshold_sig_key_from_pem_file, public_key_to_der};
use ic_protobuf::types::v1 as pb;
use ic_recovery::{
    RECOVERY_DIRECTORY_NAME,
    file_sync_helper::create_dir,
    ssh_helper::SshHelper,
    util::{SshUser, block_on, subnet_id_from_str},
};
use ic_state_manifest::{Manifest, encode_manifest, validate_manifest};
use ic_state_tool::commands::verify_manifest::parse_manifest;
use ic_subnet_merging_canister::{AppendChunkArgs, Artifact, Merge, SubmitMergeArgs};
use ic_sys::utility_command::UtilityCommand;
use ic_types::{CryptoHashOfState, consensus::CatchUpPackage, crypto::CryptoHash};
use prost::Message;
use slog::{Logger, info, warn};
use url::Url;

use std::{
    fs::File,
    net::IpAddr,
    path::{Path, PathBuf},
};

#[cfg(test)]
mod tests;

/// The size of the chunks artifacts are uploaded in, below the size limit of
/// ingress messages.
const CHUNK_SIZE: usize = 1 << 20; // 1 MiB

/// Where the subnet merging canister is, and what calls to it are signed with.
#[derive(Clone, Debug, Args)]
pub struct CanisterArgs {
    /// The URL of an API boundary node, or of a replica on the subnet of the
    /// subnet merging canister.
    #[clap(long, default_value = "https://icp-api.io")]
    pub url: Url,

    /// The ID of the subnet merging canister.
    #[clap(long)]
    pub canister_id: Principal,

    /// A PEM file holding the NNS public key that responses are verified
    /// against. By default, the mainnet NNS public key is used.
    #[clap(long)]
    pub nns_public_key_pem_file: Option<PathBuf>,

    /// A PEM file holding the secret key to sign calls with. Exactly one of
    /// this and `--use-hsm` is required.
    #[clap(long, required_unless_present = "use_hsm", conflicts_with = "use_hsm")]
    pub secret_key_pem: Option<PathBuf>,

    /// Sign calls with an HSM, through `pkcs11-tool`.
    #[clap(long, requires_all = ["hsm_slot", "hsm_key_id"])]
    pub use_hsm: bool,

    /// The slot of the HSM key. Required if `--use-hsm` is set.
    #[clap(long = "slot", requires = "use_hsm")]
    pub hsm_slot: Option<String>,

    /// The ID of the key on the HSM. Required if `--use-hsm` is set.
    #[clap(long = "key-id", requires = "use_hsm")]
    pub hsm_key_id: Option<String>,

    /// The PIN unlocking the HSM. If `--use-hsm` is set without it, the
    /// command asks for the PIN and does not show it as it is typed, which
    /// keeps the PIN out of the shell history and off the screen.
    #[clap(long = "pin", requires = "use_hsm")]
    pub hsm_pin: Option<String>,
}

/// The two subnets of a merge.
#[derive(Clone, Debug, Args)]
pub struct SubnetArgs {
    /// The ID of the subnet that was merged away and deleted.
    #[clap(long, value_parser = subnet_id_from_str)]
    pub source_subnet_id: SubnetId,

    /// The ID of the subnet that was recovered from the merged state.
    #[clap(long, value_parser = subnet_id_from_str)]
    pub destination_subnet_id: SubnetId,
}

#[derive(Clone, Debug, Args)]
pub struct DownloadArtifactsArgs {
    #[clap(flatten)]
    pub subnets: SubnetArgs,

    /// The IP address of the node the `merge` command ran on, which is
    /// accessed over SSH as `admin`.
    #[clap(long)]
    pub node_ip: IpAddr,

    /// The directory the `merge` command ran in on the node, i.e. the `--dir`
    /// it was run with. The artifacts are in its `recovery` subdirectory.
    #[clap(long)]
    pub dir: PathBuf,

    /// The path to a private key to be considered for admin SSH connections.
    #[clap(long)]
    pub admin_key_file: Option<PathBuf>,

    /// The local directory to download the artifacts and the registry versions
    /// to, under the names they have on the node. Created if it does not exist.
    #[clap(long)]
    pub target_dir: PathBuf,
}

#[derive(Clone, Debug, Args)]
pub struct UploadArtifactAndSubmitMergeArgs {
    #[clap(flatten)]
    pub canister: CanisterArgs,

    #[clap(flatten)]
    pub subnets: SubnetArgs,

    /// The directory holding the artifacts of the merge and the registry
    /// versions it is submitted with, under the names the `merge` command
    /// gives them in its recovery directory: that recovery directory itself
    /// (the `recovery` subdirectory of the `--dir` of `merge`), or the target
    /// directory of `download-artifacts`.
    #[clap(long)]
    pub artifacts_dir: PathBuf,

    /// The registry version at which the destination subnet was recovered from
    /// the merged state, i.e. at which its `catch_up_package_contents` registry
    /// record was changed for the recovery. By default, the one that the
    /// `merge` command recorded in the artifacts directory.
    #[clap(long)]
    pub merged_registry_version: Option<u64>,

    /// The registry version at which the source subnet was deleted. By default,
    /// the one that the `merge` command recorded in the artifacts directory.
    #[clap(long)]
    pub source_deletion_registry_version: Option<u64>,
}

/// The artifacts of the merge of `subnets` and the files holding them in
/// `dir`, which is laid out like the recovery directory of the `merge` command:
///
/// - for a CUP, the protobuf encoded CUP the subnet halted at
///   (`halting_cup_<subnet ID>.pb`);
/// - for a manifest, the manifest of the state the subnet halted at, in the
///   text format of `state-tool manifest` (`<subnet ID>.manifest`).
fn artifact_files(dir: &Path, subnets: &SubnetArgs) -> [(Artifact, PathBuf); 4] {
    let layout = Layout::at(dir.to_path_buf());
    let (s, d) = (subnets.source_subnet_id, subnets.destination_subnet_id);
    [
        (Artifact::SourceCup, layout.halting_cup_file(s)),
        (Artifact::SourceManifest, layout.actual_manifest_file(s)),
        (Artifact::DestinationCup, layout.halting_cup_file(d)),
        (
            Artifact::DestinationManifest,
            layout.actual_manifest_file(d),
        ),
    ]
}

/// The registry versions to submit a merge with: the given ones, and for those
/// that are not given, the ones that the `merge` command recorded in
/// `artifacts_dir` for the merge of `source_subnet_id`.
fn registry_versions(
    artifacts_dir: &Path,
    source_subnet_id: SubnetId,
    merged_registry_version: Option<u64>,
    source_deletion_registry_version: Option<u64>,
) -> Result<SubmitMergeRegistryVersions, String> {
    if let (Some(merged_registry_version), Some(source_deletion_registry_version)) =
        (merged_registry_version, source_deletion_registry_version)
    {
        return Ok(SubmitMergeRegistryVersions {
            merged_registry_version,
            source_deletion_registry_version,
        });
    }
    let recorded = Layout::at(artifacts_dir.to_path_buf())
        .read_submit_merge_registry_versions(source_subnet_id)
        .map_err(|err| {
            format!(
                "{err}. Without the registry versions that the `merge` command records once \
                 the source subnet is deleted, pass --merged-registry-version and \
                 --source-deletion-registry-version"
            )
        })?;
    Ok(SubmitMergeRegistryVersions {
        merged_registry_version: merged_registry_version
            .unwrap_or(recorded.merged_registry_version),
        source_deletion_registry_version: source_deletion_registry_version
            .unwrap_or(recorded.source_deletion_registry_version),
    })
}

/// The files that `download_artifacts` downloads, relative to the recovery
/// directory of the `merge` command: the artifacts of the merge and the
/// registry versions it is submitted with.
fn files_to_download(subnets: &SubnetArgs) -> Vec<PathBuf> {
    let recovery_dir = Path::new("");
    artifact_files(recovery_dir, subnets)
        .into_iter()
        .map(|(_, file)| file)
        .chain([Layout::at(recovery_dir.to_path_buf()).submit_merge_registry_versions_file()])
        .collect()
}

/// Downloads the artifacts of a merge and the registry versions it is submitted
/// with from the recovery directory of the `merge` command on a node, over
/// SSH, and checks that they can be read.
pub fn download_artifacts(args: DownloadArtifactsArgs, logger: &Logger) -> Result<(), String> {
    let recovery_dir = args.dir.join(RECOVERY_DIRECTORY_NAME);
    let ssh_helper = SshHelper::new(
        logger.clone(),
        SshUser::Admin,
        args.node_ip,
        false, // require_confirmation: run commands without asking first
        args.admin_key_file.clone(),
    );
    let includes = files_to_download(&args.subnets);
    info!(
        logger,
        "Downloading the artifacts and registry versions of the merge of subnet {} into subnet \
         {} from {} on node {} to {}",
        args.subnets.source_subnet_id,
        args.subnets.destination_subnet_id,
        recovery_dir.display(),
        args.node_ip,
        args.target_dir.display(),
    );

    create_dir(&args.target_dir).map_err(|err| err.to_string())?;
    ssh_helper
        .rsync_includes(
            &includes,
            ssh_helper.remote_path(&recovery_dir),
            &args.target_dir,
        )
        .map_err(|err| format!("failed to download the artifacts: {err}"))?;

    for (artifact, file) in artifact_files(&args.target_dir, &args.subnets) {
        let bytes = read_artifact(artifact, &file)?;
        info!(
            logger,
            "Downloaded {artifact:?} to {} ({} bytes as uploaded)",
            file.display(),
            bytes.len()
        );
    }
    let layout = Layout::at(args.target_dir.clone());
    let registry_versions = layout
        .read_submit_merge_registry_versions(args.subnets.source_subnet_id)
        .map_err(|err| err.to_string())?;
    info!(
        logger,
        "Downloaded the registry versions to {} (merged registry version {}, source deletion \
         registry version {})",
        layout.submit_merge_registry_versions_file().display(),
        registry_versions.merged_registry_version,
        registry_versions.source_deletion_registry_version,
    );
    Ok(())
}

/// Uploads the artifacts of a merge to the subnet merging canister, then
/// submits the merge and logs the merge that the canister records.
///
/// All artifacts and the registry versions are read before any artifact is
/// uploaded, so that a missing or malformed one fails the command before it
/// stages anything.
pub fn upload_artifacts_and_submit_merge(
    args: UploadArtifactAndSubmitMergeArgs,
    logger: &Logger,
) -> Result<(), String> {
    let artifacts = artifact_files(&args.artifacts_dir, &args.subnets)
        .into_iter()
        .map(|(artifact, file)| {
            let bytes = read_artifact(artifact, &file)?;
            Ok((artifact, file, bytes))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let SubmitMergeRegistryVersions {
        merged_registry_version,
        source_deletion_registry_version,
    } = registry_versions(
        &args.artifacts_dir,
        args.subnets.source_subnet_id,
        args.merged_registry_version,
        args.source_deletion_registry_version,
    )?;
    let canister = CanisterClient::new(&args.canister)?;
    let sender = canister.sender()?;
    let submit_args = SubmitMergeArgs {
        source_subnet_id: args.subnets.source_subnet_id.get().0,
        destination_subnet_id: args.subnets.destination_subnet_id.get().0,
        merged_registry_version,
        source_deletion_registry_version,
    };

    block_on(async {
        for (artifact, file, bytes) in &artifacts {
            info!(
                logger,
                "Uploading {artifact:?} ({} bytes, from {}) to the subnet merging canister {} as \
                 {sender}",
                bytes.len(),
                file.display(),
                canister.canister_id,
            );
            upload(&canister, *artifact, bytes, logger).await?;
        }

        info!(
            logger,
            "Submitting the merge of subnet {} into subnet {} (merged registry version {}, source \
             deletion registry version {}) to the subnet merging canister {} as {sender}",
            args.subnets.source_subnet_id,
            args.subnets.destination_subnet_id,
            merged_registry_version,
            source_deletion_registry_version,
            canister.canister_id,
        );
        canister
            .update("submit_merge", encode(&submit_args)?)
            .await?;
        let reply = canister
            .replicated_query("get_merge", encode(&submit_args.source_subnet_id)?)
            .await?;
        let merge = Decode!(&reply, Option<Merge>)
            .map_err(|err| format!("failed to decode the reply of get_merge: {err}"))?
            .ok_or_else(|| {
                format!(
                    "the subnet merging canister accepted the merge, but holds no merge of \
                     subnet {}",
                    args.subnets.source_subnet_id
                )
            })?;
        info!(
            logger,
            "The subnet merging canister recorded the merge: {merge:#?}"
        );
        Ok(())
    })
}

/// The calls to the subnet merging canister that uploading an artifact makes.
trait Staging {
    /// The number of bytes of `artifact` staged in the canister.
    async fn staged_size(&self, artifact: Artifact) -> Result<usize, String>;

    async fn append_chunk(&self, args: AppendChunkArgs) -> Result<(), String>;
}

/// Uploads `bytes` as `artifact`, in chunks of `CHUNK_SIZE`, starting after
/// the bytes of `artifact` staged already.
///
/// Bytes of the artifact that are staged already, e.g. by an earlier upload
/// that failed midway, are taken to be the first bytes of `bytes`, and only
/// the rest of `bytes` is uploaded. The staged bytes cannot be compared with
/// `bytes`, as the canister only returns how many there are. If they are other
/// bytes, e.g. of another file, the staged artifact is neither file, and
/// `submit_merge` rejects it. Then all staged artifacts have to be discarded,
/// by calling `clear_staged` of the canister, and uploaded again.
async fn upload(
    canister: &impl Staging,
    artifact: Artifact,
    bytes: &[u8],
    logger: &Logger,
) -> Result<(), String> {
    let staged = canister.staged_size(artifact).await?;
    if staged > bytes.len() {
        return Err(format!(
            "{staged} bytes of {artifact:?} are staged already, more than the {} bytes of the \
             file",
            bytes.len(),
        ));
    }
    if staged > 0 {
        warn!(
            logger,
            "{staged} bytes of {artifact:?} are staged already, uploading only the rest of the \
             file"
        );
    }

    for offset in (staged..bytes.len()).step_by(CHUNK_SIZE) {
        let end = bytes.len().min(offset + CHUNK_SIZE);
        canister
            .append_chunk(AppendChunkArgs {
                artifact,
                offset: offset as u64,
                chunk: bytes[offset..end].to_vec(),
            })
            .await?;
        info!(
            logger,
            "Uploaded {end} of {} bytes of {artifact:?}",
            bytes.len()
        );
    }

    let staged = canister.staged_size(artifact).await?;
    if staged != bytes.len() {
        return Err(format!(
            "after the upload, {staged} bytes of {artifact:?} are staged instead of {}",
            bytes.len()
        ));
    }
    info!(logger, "{artifact:?} is staged");
    Ok(())
}

/// Reads the artifact from `file`, encoded as the canister takes it.
fn read_artifact(artifact: Artifact, file: &Path) -> Result<Vec<u8>, String> {
    match artifact {
        Artifact::SourceCup | Artifact::DestinationCup => {
            let bytes = std::fs::read(file)
                .map_err(|err| format!("failed to read {}: {err}", file.display()))?;
            // Decoding the protobuf does not show that the file holds a CUP:
            // every file whose bytes are well-formed protobuf decodes, even an
            // empty one. Converting the protobuf does.
            pb::CatchUpPackage::decode(bytes.as_slice())
                .map_err(|err| err.to_string())
                .and_then(|proto| CatchUpPackage::try_from(&proto).map_err(|err| err.to_string()))
                .map_err(|err| {
                    format!(
                        "{} does not hold a protobuf encoded CUP: {err}",
                        file.display()
                    )
                })?;
            Ok(bytes)
        }
        Artifact::SourceManifest | Artifact::DestinationManifest => {
            // The file holds the manifest as text, while the canister takes
            // its protobuf encoding, which the root hash of a manifest, i.e.
            // the state hash of a CUP, is computed from.
            let reader = File::open(file)
                .map_err(|err| format!("failed to open {}: {err}", file.display()))?;
            let (version, file_table, chunk_table, root_hash) = parse_manifest(reader)
                .map_err(|err| format!("failed to parse the manifest {}: {err}", file.display()))?;
            let manifest = Manifest::new(version, file_table, chunk_table);
            // The file also holds the root hash of the manifest, which the
            // manifest only has if none of its files or chunks is missing or
            // changed.
            validate_manifest(
                &manifest,
                &CryptoHashOfState::from(CryptoHash::from(root_hash.to_vec())),
            )
            .map_err(|err| format!("the manifest {} is invalid: {err}", file.display()))?;
            Ok(encode_manifest(&manifest))
        }
    }
}

fn encode<T: candid::CandidType>(value: &T) -> Result<Vec<u8>, String> {
    Encode!(value).map_err(|err| format!("failed to encode {}: {err}", std::any::type_name::<T>()))
}

/// Calls the subnet merging canister.
struct CanisterClient {
    agent: Agent,
    canister_id: Principal,
}

impl CanisterClient {
    fn new(args: &CanisterArgs) -> Result<Self, String> {
        let agent = Agent::builder()
            .with_url(args.url.as_str())
            .with_boxed_identity(identity(args)?)
            .build()
            .map_err(|err| format!("failed to build an agent: {err}"))?;
        // Without a root key, the agent verifies responses against the mainnet
        // NNS public key.
        if let Some(path) = &args.nns_public_key_pem_file {
            let key = parse_threshold_sig_key_from_pem_file(path).map_err(|err| {
                format!(
                    "failed to read the NNS public key from {}: {err}",
                    path.display()
                )
            })?;
            agent.set_root_key(public_key_to_der(&key.into_bytes())?);
        }
        Ok(Self {
            agent,
            canister_id: args.canister_id,
        })
    }

    fn sender(&self) -> Result<Principal, String> {
        self.agent.get_principal()
    }

    async fn update(&self, method: &str, arg: Vec<u8>) -> Result<Vec<u8>, String> {
        self.agent
            .update(&self.canister_id, method)
            .with_arg(arg)
            .call_and_wait()
            .await
            .map_err(|err| format!("the call of {method} failed: {err}"))
    }

    async fn replicated_query(&self, method: &str, arg: Vec<u8>) -> Result<Vec<u8>, String> {
        self.update(method, arg).await
    }
}

impl Staging for CanisterClient {
    async fn staged_size(&self, artifact: Artifact) -> Result<usize, String> {
        let reply = self
            .replicated_query("get_staged_sizes", encode(&())?)
            .await?;
        let sizes = Decode!(&reply, Vec<(Artifact, u64)>)
            .map_err(|err| format!("failed to decode the reply of get_staged_sizes: {err}"))?;
        Ok(sizes
            .into_iter()
            .find(|(staged, _)| *staged == artifact)
            .map_or(0, |(_, size)| size as usize))
    }

    async fn append_chunk(&self, args: AppendChunkArgs) -> Result<(), String> {
        self.update("append_chunk", encode(&args)?)
            .await
            .map(|_| ())
    }
}

/// The identity that calls are signed with. Asks for the PIN of the HSM if
/// calls are signed with an HSM and `args` holds no PIN.
fn identity(args: &CanisterArgs) -> Result<Box<dyn Identity>, String> {
    if args.use_hsm {
        let required = |value: &Option<String>, arg: &str| {
            value
                .clone()
                .ok_or_else(|| format!("{arg} is required if --use-hsm is set"))
        };
        let slot = required(&args.hsm_slot, "--slot")?;
        let key_id = required(&args.hsm_key_id, "--key-id")?;
        let pin = match &args.hsm_pin {
            Some(pin) => pin.clone(),
            None => read_hsm_pin()?,
        };
        return Ok(Box::new(HsmIdentity::new(slot, key_id, pin)?));
    }
    let path = args
        .secret_key_pem
        .as_ref()
        .ok_or("either --secret-key-pem or --use-hsm is required")?;
    let pem =
        std::fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    if let Ok(identity) = Secp256k1Identity::from_pem(&pem) {
        return Ok(Box::new(identity));
    }
    if let Ok(identity) = Prime256v1Identity::from_pem(&pem) {
        return Ok(Box::new(identity));
    }
    BasicIdentity::from_pem(&pem)
        .map(|identity| Box::new(identity) as Box<dyn Identity>)
        .map_err(|err| {
            format!(
                "{} holds no secp256k1, prime256v1 or Ed25519 secret key: {err}",
                path.display()
            )
        })
}

/// Asks for the PIN of the HSM on the terminal, without showing the PIN as it
/// is typed.
fn read_hsm_pin() -> Result<String, String> {
    dialoguer::Password::new()
        .with_prompt("Enter the HSM PIN")
        .interact()
        .map_err(|err| format!("failed to read the HSM PIN, which --pin also takes: {err}"))
}

/// Keeps the USB HSM attached for as long as it lives.
///
/// On GuestOS, the USB HSM is plugged into the host, which hands it to the
/// guest only while the guest asks for it. Anywhere else, the HSM is plugged
/// into the machine itself, and attaching and detaching it do nothing.
struct AttachedHsm;

impl AttachedHsm {
    fn attach() -> Self {
        UtilityCommand::try_to_attach_hsm();
        Self
    }
}

impl Drop for AttachedHsm {
    fn drop(&mut self) {
        UtilityCommand::try_to_detach_hsm();
    }
}

/// An identity whose key is on an HSM, which signs through `pkcs11-tool` like
/// `ic-admin --use-hsm` does. The HSM signer of `ic-admin` is for the agent of
/// `ic_canister_client`, not for `ic_agent`, and panics on errors.
struct HsmIdentity {
    slot: String,
    key_id: String,
    pin: String,
    /// The DER encoded public key.
    public_key: Vec<u8>,
    /// The HSM stays attached for all calls of a command, rather than being
    /// attached for each signature, as attaching it takes seconds.
    _attached: AttachedHsm,
}

impl HsmIdentity {
    fn new(slot: String, key_id: String, pin: String) -> Result<Self, String> {
        let attached = AttachedHsm::attach();
        let public_key = UtilityCommand::read_public_key(Some(&slot), Some(&key_id))
            .execute()
            .map_err(|err| format!("failed to read the public key from the HSM: {err}"))?;
        Ok(Self {
            slot,
            key_id,
            pin,
            public_key,
            _attached: attached,
        })
    }

    /// The message of `err`, a failure of a command signing with the HSM, which
    /// spells out the command line, without the PIN on it.
    fn redact_pin(&self, err: impl std::fmt::Display) -> String {
        err.to_string()
            .replace(&format!("--pin {}", self.pin), "--pin <redacted>")
    }
}

impl Identity for HsmIdentity {
    fn sender(&self) -> Result<Principal, String> {
        Ok(Principal::self_authenticating(&self.public_key))
    }

    fn public_key(&self) -> Option<Vec<u8>> {
        Some(self.public_key.clone())
    }

    fn sign(&self, content: &EnvelopeContent) -> Result<Signature, String> {
        self.sign_arbitrary(&content.to_request_id().signable())
    }

    fn sign_delegation(&self, content: &Delegation) -> Result<Signature, String> {
        self.sign_arbitrary(&content.signable())
    }

    /// Signs the SHA-256 hash of `content` with ECDSA, yielding the signature
    /// in the 64 byte encoding that the IC takes.
    fn sign_arbitrary(&self, content: &[u8]) -> Result<Signature, String> {
        let signature = UtilityCommand::sign_message(
            content.to_vec(),
            Some(&self.slot),
            Some(&self.pin),
            Some(&self.key_id),
        )
        .execute()
        .map_err(|err| format!("failed to sign with the HSM: {}", self.redact_pin(err)))?;
        Ok(Signature {
            public_key: self.public_key(),
            signature: Some(signature),
            delegations: None,
        })
    }
}
