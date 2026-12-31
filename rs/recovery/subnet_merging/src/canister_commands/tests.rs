use super::*;
use ic_test_utilities_consensus::{fake::Fake, make_genesis};
use ic_types::consensus::dkg::DkgSummary;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// Stages artifacts in memory. Like the subnet merging canister, it rejects a
/// chunk whose offset is not the number of bytes of its artifact staged so far.
#[derive(Default)]
struct FakeCanister {
    staged: RefCell<BTreeMap<Artifact, Vec<u8>>>,
    /// The offsets and lengths of the chunks appended, in order. Their
    /// artifacts are not recorded, as every test that checks the chunks
    /// appended uploads a single artifact.
    appended: RefCell<Vec<(u64, usize)>>,
    /// Mocks a failure of `append_chunk`: if set, the number of further calls
    /// of `append_chunk` that succeed before one fails, staging nothing.
    calls_before_failure: Cell<Option<usize>>,
}

impl FakeCanister {
    fn with_staged(artifact: Artifact, bytes: &[u8]) -> Self {
        let canister = Self::default();
        canister
            .staged
            .borrow_mut()
            .insert(artifact, bytes.to_vec());
        canister
    }

    fn staged(&self, artifact: Artifact) -> Vec<u8> {
        self.staged
            .borrow()
            .get(&artifact)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns the offsets and lengths of the chunks appended since the last
    /// call.
    fn take_appended(&self) -> Vec<(u64, usize)> {
        self.appended.take()
    }
}

impl Staging for FakeCanister {
    async fn staged_size(&self, artifact: Artifact) -> Result<usize, String> {
        Ok(self.staged(artifact).len())
    }

    async fn append_chunk(&self, args: AppendChunkArgs) -> Result<(), String> {
        match self.calls_before_failure.get() {
            Some(0) => {
                self.calls_before_failure.set(None);
                return Err("injected failure".to_string());
            }
            Some(calls) => self.calls_before_failure.set(Some(calls - 1)),
            None => {}
        }
        assert!(args.chunk.len() <= CHUNK_SIZE, "chunk above CHUNK_SIZE");
        let mut staged = self.staged.borrow_mut();
        let bytes = staged.entry(args.artifact).or_default();
        if args.offset != bytes.len() as u64 {
            return Err(format!(
                "chunk at offset {}, but {} bytes are staged",
                args.offset,
                bytes.len()
            ));
        }
        bytes.extend_from_slice(&args.chunk);
        self.appended
            .borrow_mut()
            .push((args.offset, args.chunk.len()));
        Ok(())
    }
}

/// `len` bytes that differ between chunks.
fn artifact_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn logger() -> Logger {
    Logger::root(slog::Discard, slog::o!())
}

const C: usize = CHUNK_SIZE;

#[test]
fn uploads_artifacts_in_chunks() {
    for (len, expected_chunks) in [
        (1, vec![(0, 1)]),
        (C, vec![(0, C)]),
        (C + 1, vec![(0, C), (C as u64, 1)]),
        (2 * C, vec![(0, C), (C as u64, C)]),
        (
            2 * C + 123,
            vec![(0, C), (C as u64, C), (2 * C as u64, 123)],
        ),
    ] {
        let bytes = artifact_bytes(len);
        let canister = FakeCanister::default();

        block_on(upload(
            &canister,
            Artifact::SourceManifest,
            &bytes,
            &logger(),
        ))
        .unwrap();

        assert_eq!(canister.take_appended(), expected_chunks, "len {len}");
        assert!(
            canister.staged(Artifact::SourceManifest) == bytes,
            "len {len}: the staged bytes differ from the artifact"
        );
    }
}

#[test]
fn resumes_an_upload_that_failed_midway() {
    let bytes = artifact_bytes(3 * C + 123);
    let canister = FakeCanister::default();
    // The third chunk fails to upload.
    canister.calls_before_failure.set(Some(2));

    let err = block_on(upload(
        &canister,
        Artifact::DestinationManifest,
        &bytes,
        &logger(),
    ))
    .unwrap_err();
    assert!(err.contains("injected failure"), "{err}");
    assert_eq!(canister.take_appended(), vec![(0, C), (C as u64, C)]);

    // Retrying uploads only the chunks that were not staged yet.
    block_on(upload(
        &canister,
        Artifact::DestinationManifest,
        &bytes,
        &logger(),
    ))
    .unwrap();
    assert_eq!(
        canister.take_appended(),
        vec![(2 * C as u64, C), (3 * C as u64, 123)]
    );
    assert!(canister.staged(Artifact::DestinationManifest) == bytes);
}

#[test]
fn resumes_an_upload_of_bytes_staged_by_others() {
    // Bytes staged up to an offset within a chunk, e.g. by another principal
    // uploading in chunks of a different size.
    let bytes = artifact_bytes(2 * C);
    let staged = C / 2;
    let canister = FakeCanister::with_staged(Artifact::SourceCup, &bytes[..staged]);

    block_on(upload(&canister, Artifact::SourceCup, &bytes, &logger())).unwrap();

    assert_eq!(
        canister.take_appended(),
        vec![(staged as u64, C), ((staged + C) as u64, C - staged)]
    );
    assert!(canister.staged(Artifact::SourceCup) == bytes);
}

#[test]
fn uploads_nothing_if_the_artifact_is_staged_already() {
    let bytes = artifact_bytes(C + 1);
    let canister = FakeCanister::with_staged(Artifact::DestinationCup, &bytes);

    block_on(upload(
        &canister,
        Artifact::DestinationCup,
        &bytes,
        &logger(),
    ))
    .unwrap();

    assert_eq!(canister.take_appended(), vec![]);
    assert!(canister.staged(Artifact::DestinationCup) == bytes);
}

#[test]
fn rejects_more_staged_bytes_than_the_artifact_holds() {
    let bytes = artifact_bytes(C + 1);
    let canister = FakeCanister::with_staged(Artifact::SourceManifest, &artifact_bytes(C + 2));

    let err = block_on(upload(
        &canister,
        Artifact::SourceManifest,
        &bytes,
        &logger(),
    ))
    .unwrap_err();

    assert!(err.contains("more than the"), "{err}");
    assert_eq!(canister.take_appended(), vec![]);
}

#[test]
fn uploads_only_the_given_artifact() {
    let staged_cup = artifact_bytes(10);
    let canister = FakeCanister::with_staged(Artifact::SourceCup, &staged_cup);
    let bytes = artifact_bytes(C + 1);

    block_on(upload(
        &canister,
        Artifact::SourceManifest,
        &bytes,
        &logger(),
    ))
    .unwrap();

    assert_eq!(canister.take_appended(), vec![(0, C), (C as u64, 1)]);
    assert!(canister.staged(Artifact::SourceManifest) == bytes);
    assert_eq!(canister.staged(Artifact::SourceCup), staged_cup);
}

#[test]
fn artifact_files_are_named_as_in_the_recovery_directory() {
    let s = SubnetId::from(ic_base_types::PrincipalId::new_subnet_test_id(1));
    let d = SubnetId::from(ic_base_types::PrincipalId::new_subnet_test_id(2));
    let subnets = SubnetArgs {
        source_subnet_id: s,
        destination_subnet_id: d,
    };

    // `download_artifacts` relies on these being relative to the directory.
    assert_eq!(
        artifact_files(Path::new(""), &subnets),
        [
            (
                Artifact::SourceCup,
                PathBuf::from(format!("halting_cup_{s}.pb"))
            ),
            (
                Artifact::SourceManifest,
                PathBuf::from(format!("{s}.manifest"))
            ),
            (
                Artifact::DestinationCup,
                PathBuf::from(format!("halting_cup_{d}.pb"))
            ),
            (
                Artifact::DestinationManifest,
                PathBuf::from(format!("{d}.manifest"))
            ),
        ]
    );
    assert_eq!(
        artifact_files(Path::new("/dir"), &subnets)[0].1,
        PathBuf::from(format!("/dir/halting_cup_{s}.pb"))
    );
    assert_eq!(
        files_to_download(&subnets),
        [
            PathBuf::from(format!("halting_cup_{s}.pb")),
            PathBuf::from(format!("{s}.manifest")),
            PathBuf::from(format!("halting_cup_{d}.pb")),
            PathBuf::from(format!("{d}.manifest")),
            PathBuf::from("submit_merge_registry_versions.json"),
        ]
    );
}

#[test]
fn registry_versions_default_to_the_recorded_ones() {
    let s = SubnetId::from(ic_base_types::PrincipalId::new_subnet_test_id(1));
    let other = SubnetId::from(ic_base_types::PrincipalId::new_subnet_test_id(2));
    let dir = tempfile::tempdir().unwrap();
    let versions =
        |merged_registry_version, source_deletion_registry_version| SubmitMergeRegistryVersions {
            merged_registry_version,
            source_deletion_registry_version,
        };

    // Nothing is recorded: both versions have to be given.
    assert_eq!(
        registry_versions(dir.path(), s, Some(1), Some(2)),
        Ok(versions(1, 2))
    );
    for (merged, deletion) in [(None, None), (Some(1), None), (None, Some(2))] {
        let err = registry_versions(dir.path(), s, merged, deletion).unwrap_err();
        assert!(err.contains("--merged-registry-version"), "{err}");
        assert!(err.contains("--source-deletion-registry-version"), "{err}");
    }

    Layout::at(dir.path().to_path_buf())
        .write_submit_merge_registry_versions(s, versions(42, 45))
        .unwrap();

    assert_eq!(
        registry_versions(dir.path(), s, None, None),
        Ok(versions(42, 45))
    );
    assert_eq!(
        registry_versions(dir.path(), s, Some(1), None),
        Ok(versions(1, 45))
    );
    assert_eq!(
        registry_versions(dir.path(), s, None, Some(2)),
        Ok(versions(42, 2))
    );
    assert_eq!(
        registry_versions(dir.path(), s, Some(1), Some(2)),
        Ok(versions(1, 2))
    );

    // The versions recorded for the merge of another subnet are not used.
    let err = registry_versions(dir.path(), other, None, None).unwrap_err();
    assert!(err.contains("not for subnet"), "{err}");
}

/// Writes `bytes` to a file and reads them as a CUP artifact.
fn read_cup(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("cup.pb");
    std::fs::write(&file, bytes).unwrap();
    read_artifact(Artifact::SourceCup, &file)
}

#[test]
fn reads_a_cup_as_its_file_holds_it() {
    let bytes = pb::CatchUpPackage::from(make_genesis(DkgSummary::fake())).encode_to_vec();

    assert_eq!(read_cup(&bytes), Ok(bytes));
}

#[test]
fn rejects_a_cup_whose_content_does_not_decode() {
    let cup = pb::CatchUpPackage::from(make_genesis(DkgSummary::fake()));
    let without_content = pb::CatchUpPackage {
        content: vec![],
        ..cup.clone()
    };
    let with_malformed_content = pb::CatchUpPackage {
        content: vec![0xff; 8],
        ..cup.clone()
    };
    let without_signer = pb::CatchUpPackage {
        signer: None,
        ..cup
    };

    for bytes in [
        // An empty file decodes as a protobuf without any field set.
        vec![],
        vec![0xff; 8],
        without_content.encode_to_vec(),
        with_malformed_content.encode_to_vec(),
        without_signer.encode_to_vec(),
    ] {
        let err = read_cup(&bytes).unwrap_err();
        assert!(
            err.contains("does not hold a protobuf encoded CUP"),
            "{err}"
        );
    }
}

/// Writes the manifest of a checkpoint holding a single file to a file, as
/// text, and returns the file.
fn write_manifest(dir: &Path) -> PathBuf {
    let checkpoint = dir.join("checkpoint");
    std::fs::create_dir(&checkpoint).unwrap();
    std::fs::write(checkpoint.join("file.bin"), artifact_bytes(1000)).unwrap();
    let file = dir.join("manifest");
    ic_subnet_tools::state_tool_helper::compute_manifest(&checkpoint, &file).unwrap();
    file
}

#[test]
fn reads_a_manifest_as_its_protobuf_encoding() {
    let dir = tempfile::tempdir().unwrap();
    let file = write_manifest(dir.path());

    let bytes = read_artifact(Artifact::SourceManifest, &file).unwrap();

    let (version, file_table, chunk_table, _) = parse_manifest(File::open(&file).unwrap()).unwrap();
    assert_eq!(file_table.len(), 1);
    assert_eq!(chunk_table.len(), 1);
    assert_eq!(
        bytes,
        encode_manifest(&Manifest::new(version, file_table, chunk_table))
    );
}

#[test]
fn rejects_a_manifest_that_does_not_have_its_root_hash() {
    let dir = tempfile::tempdir().unwrap();
    let file = write_manifest(dir.path());
    let text = std::fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let position = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix)).unwrap();
    // The only row of the chunk table: after the 3 header lines of the table.
    let chunk_row = position("CHUNK TABLE") + 3;
    assert!(chunk_row < position("ROOT HASH"), "{text}");

    let without_chunk: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != chunk_row)
        .map(|(_, line)| *line)
        .collect();
    // The chunk is the whole file, of 1000 bytes.
    let other_chunk_row = lines[chunk_row].replace("1000 |", "1001 |");
    assert_ne!(other_chunk_row, lines[chunk_row]);
    let with_other_chunk_size = text.replace(lines[chunk_row], &other_chunk_row);
    let root_hash = lines[position("ROOT HASH")];
    let with_other_root_hash = text.replace(root_hash, &format!("ROOT HASH: {}", "00".repeat(32)));

    for tampered in [
        without_chunk.join("\n"),
        with_other_chunk_size,
        with_other_root_hash,
    ] {
        std::fs::write(&file, tampered).unwrap();
        let err = read_artifact(Artifact::SourceManifest, &file).unwrap_err();
        assert!(err.contains("is invalid"), "{err}");
    }
}

#[derive(Debug, clap::Parser)]
struct CanisterCommand {
    #[clap(flatten)]
    canister: CanisterArgs,
}

fn parse_canister_args(args: &[&str]) -> Result<CanisterArgs, clap::Error> {
    use clap::Parser;
    let args = ["command", "--canister-id", "aaaaa-aa"].iter().chain(args);
    CanisterCommand::try_parse_from(args).map(|command| command.canister)
}

#[test]
fn takes_a_pem_file_or_an_hsm_with_an_optional_pin() {
    let args = parse_canister_args(&["--secret-key-pem", "key.pem"]).unwrap();
    assert!(!args.use_hsm);

    let hsm = ["--use-hsm", "--slot", "0", "--key-id", "01"];
    let args = parse_canister_args(&hsm).unwrap();
    assert!(args.use_hsm);
    assert_eq!(args.hsm_pin, None);

    let args = parse_canister_args(&[&hsm[..], &["--pin", "246813"]].concat()).unwrap();
    assert_eq!(args.hsm_pin, Some("246813".to_string()));

    for rejected in [
        &[][..],
        &["--use-hsm"],
        &["--use-hsm", "--slot", "0"],
        &["--use-hsm", "--key-id", "01"],
        &["--secret-key-pem", "key.pem", "--pin", "246813"],
        &[&hsm[..], &["--secret-key-pem", "key.pem"]].concat(),
    ] {
        assert!(parse_canister_args(rejected).is_err(), "{rejected:?}");
    }
}

#[test]
fn hsm_errors_do_not_reveal_the_pin() {
    let identity = HsmIdentity {
        slot: "0".to_string(),
        key_id: "01".to_string(),
        pin: "246813".to_string(),
        public_key: vec![],
        _attached: AttachedHsm,
    };
    let command = UtilityCommand::sign_message(vec![], Some("0"), Some("246813"), Some("01"));
    let err = format!("Error while running '{command}': CKR_PIN_INCORRECT");
    assert!(err.contains("246813"));

    let redacted = identity.redact_pin(err);

    assert!(!redacted.contains("246813"), "{redacted}");
    assert!(redacted.contains("--pin <redacted>"), "{redacted}");
    assert!(redacted.contains("CKR_PIN_INCORRECT"), "{redacted}");
}
