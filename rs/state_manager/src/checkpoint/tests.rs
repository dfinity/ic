use super::*;
use crate::{
    NUMBER_OF_CHECKPOINT_THREADS, StateManagerMetrics, flush_tip_channel, spawn_tip_thread,
};
use ic_base_types::NumSeconds;
use ic_config::state_manager::lsmt_config_default;
use ic_logger::ReplicaLogger;
use ic_management_canister_types_private::{CanisterStatusType, SnapshotSource};
use ic_metrics::MetricsRegistry;
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::{
    CallContextManager, CanisterStatus, ExecutionState, ExportedFunctions, NumWasmPages, PageIndex,
    canister_state::execution_state::{WasmBinary, WasmMetadata},
    canister_state::system_state::log_memory_store::LogMemoryStore,
    page_map::{Buffer, TestPageAllocatorFileDescriptorImpl},
    testing::{ReplicatedStateTesting, SystemStateTesting},
};
use ic_state_layout::{
    CANISTER_FILE, CANISTER_STATES_DIR, CHECKPOINTS_DIR, SYSTEM_METADATA_FILE, StateLayout,
};
use ic_sys::PAGE_SIZE;
use ic_test_utilities_logger::with_test_replica_logger;
use ic_test_utilities_state::{canister_ids, new_canister_state};
use ic_test_utilities_tmpdir::tmpdir;
use ic_test_utilities_types::{
    ids::{canister_test_id, message_test_id, subnet_test_id, user_test_id},
    messages::IngressBuilder,
};
use ic_types::{
    CanisterId, CanisterLog, Height, NumBytes,
    malicious_flags::MaliciousFlags,
    messages::{StopCanisterCallId, StopCanisterContext},
    time::UNIX_EPOCH,
};
use ic_types_cycles::Cycles;
use ic_utils_thread::JoinOnDrop;
use ic_wasm_types::CanisterModule;
use prost::Message as _;
use std::{collections::BTreeSet, fs::OpenOptions, path::Path, time::Duration};

const INITIAL_CYCLES: Cycles = Cycles::new(1 << 36);

fn state_manager_metrics(log: &ReplicaLogger) -> StateManagerMetrics {
    let metrics_registry = ic_metrics::MetricsRegistry::new();
    StateManagerMetrics::new(&metrics_registry, log.clone())
}

fn thread_pool() -> scoped_threadpool::Pool {
    scoped_threadpool::Pool::new(NUMBER_OF_CHECKPOINT_THREADS)
}

fn empty_wasm() -> CanisterModule {
    CanisterModule::new(vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x04, 0x6e, 0x61, 0x6d, 0x65,
        0x02, 0x01, 0x00,
    ])
}

fn one_page_of(byte: u8) -> Memory {
    let contents = [byte; PAGE_SIZE];
    let delta = &[(PageIndex::from(0), &contents)];
    let mut page_map = PageMap::new_for_testing();
    page_map.update(delta);
    Memory::new(page_map, NumWasmPages::from(1))
}

fn mark_readonly(path: &std::path::Path) -> std::io::Result<()> {
    let mut permissions = path.metadata()?.permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(path, permissions)
}

fn make_checkpoint_and_get_state_impl(
    state: &mut ReplicatedState,
    height: Height,
    tip_channel: &Sender<TipRequest>,
    log: &ReplicaLogger,
) -> ReplicatedState {
    let (switched_state, cp_layout) = make_unvalidated_checkpoint(
        state.clone(),
        height,
        tip_channel,
        &state_manager_metrics(log).checkpoint_metrics,
        Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
    )
    .unwrap_or_else(|err| panic!("Expected make_unvalidated_checkpoint to succeed, got {err:?}"));
    *state = (*switched_state).clone();
    flush_tip_channel(tip_channel);
    load_checkpoint_and_validate_parallel(
        &cp_layout,
        state.metadata.own_subnet_type,
        &state_manager_metrics(log).checkpoint_metrics,
        Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
    )
    .unwrap()
}

fn make_checkpoint_and_get_state(
    state: &mut ReplicatedState,
    height: Height,
    tip_channel: &Sender<TipRequest>,
    log: &ReplicaLogger,
) -> ReplicatedState {
    make_checkpoint_and_get_state_impl(state, height, tip_channel, log)
}

fn init(
    root: &Path,
    log: &ReplicaLogger,
) -> (
    JoinOnDrop<()>,
    Sender<TipRequest>,
    StateLayout,
    StateManagerMetrics,
) {
    let layout =
        StateLayout::try_new(log.clone(), root.to_path_buf(), &MetricsRegistry::new()).unwrap();
    let tip_handler = layout.capture_tip_handler();
    let state_manager_metrics = state_manager_metrics(log);
    let (h, s) = spawn_tip_thread(
        log.clone(),
        tip_handler,
        layout.clone(),
        lsmt_config_default(),
        state_manager_metrics.clone(),
        MaliciousFlags::default(),
    );
    (h, s, layout, state_manager_metrics)
}

#[test]
fn can_make_a_checkpoint() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();

        let (_tip_handler, tip_channel, layout, _state_manager_metrics) = init(&root, &log);
        const HEIGHT: Height = Height::new(42);
        let canister_id = canister_test_id(10);

        let mut state = ReplicatedState::new(subnet_test_id(1), SubnetType::Application);
        state.put_canister_state(new_canister_state(
            canister_id,
            user_test_id(24).get(),
            INITIAL_CYCLES,
            NumSeconds::from(100_000),
        ));

        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        // Ensure that checkpoint data is now available via layout API.
        assert_eq!(layout.verified_checkpoint_heights().unwrap(), vec![HEIGHT]);
        let checkpoint = layout.checkpoint_verified(HEIGHT).unwrap();
        assert_eq!(checkpoint.canister_ids().unwrap(), vec![canister_id]);
        assert!(
            checkpoint
                .canister(&canister_id)
                .unwrap()
                .queues()
                .deserialize()
                .is_ok()
        );

        // Ensure the expected paths actually exist.
        let checkpoint_path = root.join(CHECKPOINTS_DIR).join("000000000000002a");
        let canister_path = checkpoint_path
            .join(CANISTER_STATES_DIR)
            .join("000000000000000a0101");

        let expected_paths = vec![
            checkpoint_path.join(SYSTEM_METADATA_FILE),
            canister_path.join(CANISTER_FILE),
        ];

        for path in expected_paths {
            assert!(path.exists(), "Expected path {} to exist", path.display());
            assert!(
                path.metadata().unwrap().permissions().readonly(),
                "Expected path {} to be readonly",
                path.display()
            );
        }
    });
}

// Root bypasses file permission bits (CAP_DAC_OVERRIDE), so to get the
// permission denial this test expects, drop that capability for the duration
// of the test (test actions run as root under Bazel remote execution).
#[test]
#[ic_test_utilities_privileges::enforce_file_permissions]
fn scratchpad_dir_is_deleted_if_checkpointing_failed() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let checkpoints_dir = root.join(CHECKPOINTS_DIR);
        let (_tip_handler, tip_channel, _layout, state_manager_metrics) = init(&root, &log);
        const HEIGHT: Height = Height::new(42);
        let canister_id = canister_test_id(10);
        let mut state = ReplicatedState::new(subnet_test_id(1), SubnetType::Application);
        state.put_canister_state(new_canister_state(
            canister_id,
            user_test_id(24).get(),
            INITIAL_CYCLES,
            NumSeconds::from(100_000),
        ));

        mark_readonly(&checkpoints_dir).unwrap();

        // Scratchpad directory is "tmp/scatchpad_{hex(height)}"
        let expected_scratchpad_dir = root.join("tmp").join("scratchpad_000000000000002a");

        let replicated_state = make_unvalidated_checkpoint(
            state,
            HEIGHT,
            &tip_channel,
            &state_manager_metrics.checkpoint_metrics,
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        );

        match replicated_state {
            Err(_) => assert!(
                !expected_scratchpad_dir.exists(),
                "Expected incomplete scratchpad to be deleted"
            ),
            Ok(_) => panic!("Expected checkpointing to fail"),
        }
    });
}

#[test]
fn can_recover_from_a_checkpoint() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id: CanisterId = canister_test_id(10);

        let wasm = empty_wasm();
        let wasm_memory = one_page_of(1);

        let mut canister_state = new_canister_state(
            canister_id,
            user_test_id(24).get(),
            INITIAL_CYCLES,
            NumSeconds::from(100_000),
        );
        let page_map = PageMap::from(&[1, 2, 3, 4][..]);
        let stable_memory = Memory::new(page_map, NumWasmPages::new(1));
        let execution_state = ExecutionState::new(
            WasmBinary::new(wasm.clone()),
            None,
            ExportedFunctions::new(BTreeSet::new()),
            wasm_memory.clone(),
            stable_memory,
            vec![],
            WasmMetadata::default(),
        );

        canister_state.execution_state = Some(execution_state);

        let own_subnet_type = SubnetType::Application;
        let mut state = ReplicatedState::new(subnet_test_id(1), own_subnet_type);
        state.put_canister_state(canister_state);
        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(canister_ids(&recovered_state), vec![canister_id]);

        let canister = recovered_state.canister_state(&canister_id).unwrap();
        assert_eq!(
            canister
                .execution_state
                .as_ref()
                .unwrap()
                .wasm_binary
                .binary
                .as_slice(),
            wasm.as_slice()
        );
        assert_eq!(
            canister.execution_state.as_ref().unwrap().wasm_memory,
            wasm_memory
        );
        assert_eq!(
            canister
                .execution_state
                .as_ref()
                .unwrap()
                .stable_memory
                .size,
            NumWasmPages::new(1)
        );

        // Verify that the deserialized stable memory is correctly retrieved.
        let mut data = vec![0, 0, 0, 0];
        let buf = Buffer::new(
            canister
                .execution_state
                .as_ref()
                .unwrap()
                .stable_memory
                .page_map
                .clone(),
        );
        buf.read(&mut data[..], 0);
        assert_eq!(data, vec![1, 2, 3, 4]);
    });
}

/// Records the broken soft invariants it observes instead of panicking.
#[derive(Default)]
struct RecordingCheckpointLoadingMetrics(std::sync::Mutex<Vec<String>>);

impl CheckpointLoadingMetrics for RecordingCheckpointLoadingMetrics {
    fn observe_broken_soft_invariant(&self, msg: String) {
        self.0.lock().unwrap().push(msg);
    }
}

/// Makes a checkpoint at `height` of a canister with two log records and
/// returns the canister's checkpointed log memory store.
fn checkpoint_canister_with_logs(
    canister_id: CanisterId,
    height: Height,
    tip_channel: &Sender<TipRequest>,
    log: &ReplicaLogger,
) -> LogMemoryStore {
    let mut canister_state = new_canister_state(
        canister_id,
        user_test_id(24).get(),
        INITIAL_CYCLES,
        NumSeconds::from(100_000),
    );
    let log_store = &mut canister_state.system_state.log_memory_store;
    log_store.resize(
        8 * 1024,
        Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
    );
    let mut delta = CanisterLog::default_delta();
    delta.add_record(1_000, b"first".to_vec());
    delta.add_record(3_000, b"second".to_vec());
    log_store.append_delta_log(&mut delta);
    let log_store = log_store.clone();

    let mut state = ReplicatedState::new(subnet_test_id(1), SubnetType::Application);
    state.put_canister_state(canister_state);
    make_checkpoint_and_get_state(&mut state, height, tip_channel, log);
    log_store
}

#[test]
fn checkpoint_persists_canister_log_metadata() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let (_tip_handler, tip_channel, layout, _metrics) = init(tmp.path(), &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id = canister_test_id(10);
        let expected = checkpoint_canister_with_logs(canister_id, HEIGHT, &tip_channel, &log);

        let checkpoint = layout.checkpoint_verified(HEIGHT).unwrap();
        let canister_layout = checkpoint.canister(&canister_id).unwrap();
        let bits =
            CanisterStateBits::try_from(canister_layout.canister().deserialize().unwrap()).unwrap();
        assert!(expected.checkpoint_metadata().is_some());
        assert_eq!(
            bits.log_memory_store_metadata,
            expected.checkpoint_metadata()
        );

        let metrics = RecordingCheckpointLoadingMetrics::default();
        let (canister_state, _) = load_canister_state(
            &canister_layout,
            &canister_id,
            CanisterSnapshots::default(),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
            &metrics,
        )
        .unwrap();
        assert_eq!(*metrics.0.lock().unwrap(), Vec::<String>::new());
        assert_eq!(
            canister_state.system_state.log_memory_store.records(None),
            expected.records(None)
        );
    });
}

#[test]
fn can_recover_canister_logs_without_reading_them() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(tmp.path(), &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id = canister_test_id(10);
        let expected = checkpoint_canister_with_logs(canister_id, HEIGHT, &tip_channel, &log);

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            SubnetType::Application,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        let log_store = &recovered_state
            .canister_state(&canister_id)
            .unwrap()
            .system_state
            .log_memory_store;
        // Everything but the records comes from the canister's checkpoint bits. In
        // debug builds, loading reads the ring buffer to check them against it.
        assert_eq!(log_store.memory_usage(), expected.memory_usage());
        assert_eq!(log_store.byte_capacity(), expected.byte_capacity());
        assert_eq!(log_store.bytes_used(), expected.bytes_used());
        assert_eq!(log_store.next_idx(), expected.next_idx());
        assert_eq!(log_store.retention(), Some(Duration::from_nanos(2_000)));
        assert_eq!(
            log_store.checkpoint_metadata(),
            expected.checkpoint_metadata()
        );
        if !cfg!(debug_assertions) {
            assert!(!log_store.maybe_page_map().unwrap().is_loaded());
        }

        assert_eq!(log_store.records(None), expected.records(None));
    });
}

#[test]
fn loading_rejects_canister_logs_without_metadata() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, _metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id = canister_test_id(10);
        checkpoint_canister_with_logs(canister_id, HEIGHT, &tip_channel, &log);

        // Drop the metadata, as in a checkpoint written by a replica that
        // doesn't persist it.
        let canister_file = root
            .join(CHECKPOINTS_DIR)
            .join("000000000000002a")
            .join(CANISTER_STATES_DIR)
            .join("000000000000000a0101")
            .join(CANISTER_FILE);
        let mut bits = ic_protobuf::state::canister_state_bits::v1::CanisterStateBits::decode(
            std::fs::read(&canister_file).unwrap().as_slice(),
        )
        .unwrap();
        assert!(bits.log_memory_limit > 0);
        bits.log_memory_store_header = None;
        bits.log_memory_store_first_timestamp = None;
        let mut permissions = std::fs::metadata(&canister_file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&canister_file, permissions).unwrap();
        std::fs::write(&canister_file, bits.encode_to_vec()).unwrap();

        let checkpoint = layout.checkpoint_verified(HEIGHT).unwrap();
        let result = load_canister_state(
            &checkpoint.canister(&canister_id).unwrap(),
            &canister_id,
            CanisterSnapshots::default(),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
            &RecordingCheckpointLoadingMetrics::default(),
        );
        match result {
            Err(CheckpointError::CorruptedLayout { message, .. }) => {
                assert!(message.contains("log memory"), "{message}");
            }
            Err(err) => panic!("unexpected error: {err}"),
            Ok(_) => panic!("loading succeeded"),
        }
    });
}

#[test]
fn can_recover_an_empty_state() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);
        let own_subnet_type = SubnetType::Application;

        let _state = make_checkpoint_and_get_state(
            &mut ReplicatedState::new(subnet_test_id(1), own_subnet_type),
            HEIGHT,
            &tip_channel,
            &log,
        );

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();
        assert!(recovered_state.canister_states().is_empty());
    });
}

#[test]
fn returns_not_found_for_missing_checkpoints() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let layout = StateLayout::try_new(log.clone(), root, &MetricsRegistry::new()).unwrap();

        const MISSING_HEIGHT: Height = Height::new(42);
        match layout
            .checkpoint_verified(MISSING_HEIGHT)
            .map_err(CheckpointError::from)
            .and_then(|c| {
                load_checkpoint(
                    &c,
                    SubnetType::Application,
                    &state_manager_metrics(&log).checkpoint_metrics,
                    Some(&mut thread_pool()),
                    Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
                )
            }) {
            Err(CheckpointError::NotFound(_)) => (),
            Err(err) => panic!("Expected to get NotFound error, got {err:?}"),
            Ok(_) => panic!("Expected to get an error, got state!"),
        }
    });
}

// Root bypasses file permission bits (CAP_DAC_OVERRIDE), so to get the
// permission denial this test expects, drop that capability for the duration
// of the test (test actions run as root under Bazel remote execution).
#[test]
#[ic_test_utilities_privileges::enforce_file_permissions]
fn reports_an_error_on_misconfiguration() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint_reports_an_error_on_misconfiguration");
        let root = tmp.path().to_path_buf();

        mark_readonly(&root).unwrap();

        let layout = StateLayout::try_new(log, root, &MetricsRegistry::new());

        assert!(layout.is_err());
        let err_msg = layout.err().unwrap().to_string();
        assert!(
            err_msg.contains("Permission denied"),
            "Expected a permission error, got {err_msg}"
        );
    });
}

#[test]
fn can_recover_a_stopping_canister() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id: CanisterId = canister_test_id(10);
        let controller = user_test_id(24).get();

        let mut canister_state = CanisterState {
            system_state: SystemState::new_stopping_for_testing(
                canister_id,
                controller,
                INITIAL_CYCLES,
                NumSeconds::from(100_000),
            ),
            execution_state: None,
            scheduler_state: Default::default(),
            canister_snapshots: CanisterSnapshots::default(),
        };

        let stop_context = StopCanisterContext::Ingress {
            sender: user_test_id(0),
            message_id: message_test_id(0),
            call_id: Some(StopCanisterCallId::new(0)),
        };
        canister_state
            .system_state
            .add_stop_context(stop_context.clone());

        let own_subnet_type = SubnetType::Application;
        let mut state = ReplicatedState::new(subnet_test_id(1), own_subnet_type);
        state.put_canister_state(canister_state);
        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(canister_ids(&recovered_state), vec![canister_id]);

        let canister = recovered_state.canister_state(&canister_id).unwrap();
        assert_eq!(
            canister.system_state.get_status(),
            &CanisterStatus::Stopping {
                stop_contexts: vec![stop_context],
                call_context_manager: CallContextManager::default(),
            }
        );
    });
}

#[test]
fn can_recover_a_stopped_canister() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id: CanisterId = canister_test_id(10);
        let controller = user_test_id(24).get();

        let canister_state = CanisterState {
            system_state: SystemState::new_stopped_for_testing(
                canister_id,
                controller,
                INITIAL_CYCLES,
                NumSeconds::from(100_000),
            ),
            execution_state: None,
            scheduler_state: Default::default(),
            canister_snapshots: CanisterSnapshots::default(),
        };

        let own_subnet_type = SubnetType::Application;
        let mut state = ReplicatedState::new(subnet_test_id(1), own_subnet_type);
        state.put_canister_state(canister_state);
        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let loaded_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(canister_ids(&loaded_state), vec![canister_id]);

        let canister = loaded_state.canister_state(&canister_id).unwrap();
        assert_eq!(canister.status(), CanisterStatusType::Stopped);
    });
}

#[test]
fn can_recover_a_running_canister() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id: CanisterId = canister_test_id(10);
        let controller = user_test_id(24).get();

        let canister_state = CanisterState {
            system_state: SystemState::new_running_for_testing(
                canister_id,
                controller,
                INITIAL_CYCLES,
                NumSeconds::from(100_000),
            ),
            execution_state: None,
            scheduler_state: Default::default(),
            canister_snapshots: CanisterSnapshots::default(),
        };

        let own_subnet_type = SubnetType::Application;
        let mut state = ReplicatedState::new(subnet_test_id(1), own_subnet_type);
        state.put_canister_state(canister_state);
        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(canister_ids(&recovered_state), vec![canister_id]);

        let canister = recovered_state.canister_state(&canister_id).unwrap();
        assert_eq!(canister.status(), CanisterStatusType::Running)
    });
}

#[test]
fn can_recover_subnet_queues() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);

        let own_subnet_type = SubnetType::Application;
        let subnet_id = subnet_test_id(1);
        let subnet_id_as_canister_id = CanisterId::from(subnet_id);
        let mut state = ReplicatedState::new(subnet_id, own_subnet_type);

        // Add an ingress message to the subnet queues to later verify
        // it gets recovered.
        state.subnet_queues_mut().push_ingress(
            IngressBuilder::new()
                .receiver(subnet_id_as_canister_id)
                .build(),
        );

        let original_state = state.clone();
        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(
            original_state.subnet_queues(),
            recovered_state.subnet_queues()
        );
    });
}

#[test]
fn can_recover_refunds() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);

        let own_subnet_type = SubnetType::Application;
        let subnet_id = subnet_test_id(1);
        let mut state = ReplicatedState::new(subnet_id, own_subnet_type);

        // Add some refunds to later verify that they get recovered.
        state.add_refund(canister_test_id(10), Cycles::new(1_000_000));
        state.add_refund(canister_test_id(11), Cycles::new(1_000_000));
        state.add_refund(canister_test_id(20), Cycles::new(2_000_000));

        let original_state = state.clone();
        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(original_state.refunds(), recovered_state.refunds());
    });
}

/// Checkpoints a state with the given `SystemMetadata::subnet_merged` value and
/// asserts that the `subnet_merged.pbuf` marker file is present iff
/// `subnet_merged`; and that the value is derived from the checkpoint.
fn test_can_derive_subnet_merged(subnet_merged: bool) {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);

        let own_subnet_type = SubnetType::Application;
        let subnet_id = subnet_test_id(1);
        let mut state = ReplicatedState::new(subnet_id, own_subnet_type);
        state.metadata.subnet_merged = subnet_merged;

        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let checkpoint_layout = layout.checkpoint_verified(HEIGHT).unwrap();
        let marker = checkpoint_layout.subnet_merged_marker();
        // A `false` flag encodes to an empty message, i.e. to no file at all.
        assert_eq!(subnet_merged, marker.raw_path().exists());
        assert_eq!(subnet_merged, marker.deserialize().unwrap().merged);

        let derived_state = load_checkpoint(
            &checkpoint_layout,
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(subnet_merged, derived_state.metadata.subnet_merged);
    });
}

#[test]
fn can_derive_subnet_merged() {
    test_can_derive_subnet_merged(true);
}

#[test]
fn can_derive_not_subnet_merged() {
    test_can_derive_subnet_merged(false);
}

#[test]
fn empty_protobufs_are_loaded_correctly() {
    with_test_replica_logger(|log| {
        let tmp = tmpdir("checkpoint");
        let root = tmp.path().to_path_buf();
        let (_tip_handler, tip_channel, layout, state_manager_metrics) = init(&root, &log);

        const HEIGHT: Height = Height::new(42);
        let canister_id = canister_test_id(1);

        let own_subnet_type = SubnetType::Application;
        let subnet_id = subnet_test_id(1);
        let mut state = ReplicatedState::new(subnet_id, own_subnet_type);
        let canister_state = new_canister_state(
            canister_id,
            user_test_id(24).get(),
            INITIAL_CYCLES,
            NumSeconds::from(100_000),
        );
        state.put_canister_state(canister_state);

        let _state = make_checkpoint_and_get_state(&mut state, HEIGHT, &tip_channel, &log);

        let recovered_state = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        let checkpoint_layout = layout.checkpoint_verified(HEIGHT).unwrap();
        let canister_layout = checkpoint_layout.canister(&canister_id).unwrap();

        let empty_protobufs = vec![
            checkpoint_layout.subnet_queues().raw_path().to_owned(),
            checkpoint_layout.ingress_history().raw_path().to_owned(),
            checkpoint_layout.refunds().raw_path().to_owned(),
            checkpoint_layout.split_marker().raw_path().to_owned(),
            checkpoint_layout
                .subnet_merged_marker()
                .raw_path()
                .to_owned(),
            canister_layout.queues().raw_path().to_owned(),
        ];

        for path in empty_protobufs {
            assert!(!path.exists());
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            assert!(path.exists());
        }

        let recovered_state_altered = load_checkpoint(
            &layout.checkpoint_verified(HEIGHT).unwrap(),
            own_subnet_type,
            &state_manager_metrics.checkpoint_metrics,
            Some(&mut thread_pool()),
            Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
        )
        .unwrap();

        assert_eq!(recovered_state, recovered_state_altered);
    });
}

/// Creates a new `CanisterState` with no `PageMap` pages to flush.
fn make_canister_state_with_no_page_map_delta() -> CanisterState {
    let canister_id = canister_test_id(10);
    let mut canister_state = new_canister_state(
        canister_id,
        user_test_id(24).get(),
        INITIAL_CYCLES,
        NumSeconds::from(100_000),
    );
    // Pretend that we just flushed the Wasm chunk store page map.
    canister_state
        .system_state
        .wasm_chunk_store
        .page_map_mut()
        .strip_unflushed_delta();
    canister_state
}

fn make_test_snapshot(
    chunk_store_has_delta: bool,
    wasm_mem_has_delta: bool,
    stable_mem_has_delta: bool,
) -> CanisterSnapshot {
    let mut chunk_store = WasmChunkStore::new_for_testing();
    if chunk_store_has_delta {
        chunk_store
            .page_map_mut()
            .update(&[(PageIndex::from(0), &[1_u8; PAGE_SIZE])]);
    }

    fn page_memory_for_test(with_delta: bool) -> PageMemory {
        let mut page_map = PageMap::new_for_testing();
        if with_delta {
            page_map.update(&[(PageIndex::from(0), &[1_u8; PAGE_SIZE])]);
        }
        PageMemory {
            page_map,
            size: NumWasmPages::new(1),
        }
    }
    let execution_snapshot = ExecutionStateSnapshot {
        wasm_binary: CanisterModule::new(vec![0x00, 0x61, 0x73, 0x6d]),
        exported_globals: vec![],
        stable_memory: page_memory_for_test(stable_mem_has_delta),
        wasm_memory: page_memory_for_test(wasm_mem_has_delta),
        global_timer: None,
        on_low_wasm_memory_hook_status: None,
    };

    CanisterSnapshot::new(
        SnapshotSource::taken_from_canister(),
        UNIX_EPOCH,
        0,
        vec![],
        chunk_store,
        execution_snapshot,
        NumBytes::from(0),
        false,
    )
}

/// Calls `flush_checkpoint_ops_and_page_maps()` and returns the
/// `PageMapToFlush` operations that were enqueued.
fn call_flush_checkpoint_ops_and_page_maps(state: &mut ReplicatedState) -> Vec<PageMapToFlush> {
    #[allow(clippy::disallowed_methods)]
    let (tip_sender, tip_receiver) = crossbeam_channel::unbounded();

    flush_checkpoint_ops_and_page_maps(state, Height::new(0), &tip_sender);

    let TipRequest::FlushPageMapDelta {
        height: _,
        pagemaps,
        unflushed_checkpoint_ops: _,
    } = tip_receiver.recv().unwrap()
    else {
        panic!("Expected TipRequest::FlushPageMapDelta");
    };
    pagemaps
}

/// Clones the `Arc<CanisterState>` and calls `flush_checkpoint_ops_and_page_maps()`.
/// Returns the `Arc<CanisterStates>` from before and after the call and the
/// `PageMapToFlush` operations it enqueued.
fn test_flush_checkpoint_ops_and_page_maps(
    canister_state: CanisterState,
) -> (Arc<CanisterState>, Arc<CanisterState>, Vec<PageMapToFlush>) {
    let canister_id = canister_state.canister_id();
    let mut state = ReplicatedState::new(subnet_test_id(1), SubnetType::Application);
    state.put_canister_state(canister_state);

    // Clone the `Arc<CanisterState>` before, so that any `Arc::make_mut()` call
    // causes the underlying `CanisterState` to be cloned (and changes the pointer).
    let canister_before = state.canister_state_arc(&canister_id).unwrap();

    let pagemaps = call_flush_checkpoint_ops_and_page_maps(&mut state);

    let canister_after = state.canister_state_arc(&canister_id).unwrap();
    (canister_before, canister_after, pagemaps)
}

#[test]
fn flush_checkpoint_ops_and_page_maps_skips_canister_with_no_deltas() {
    let canister_state = make_canister_state_with_no_page_map_delta();

    let (before, after, _) = test_flush_checkpoint_ops_and_page_maps(canister_state);

    assert!(std::ptr::eq(before.as_ref(), after.as_ref()));
}

#[test]
fn flush_checkpoint_ops_and_page_maps_strips_wasm_chunk_store() {
    let mut canister_state = make_canister_state_with_no_page_map_delta();
    canister_state
        .system_state
        .wasm_chunk_store
        .page_map_mut()
        .update(&[(PageIndex::from(0), &[1_u8; PAGE_SIZE])]);
    // Wasm chunk store now has unflushed pages.
    assert!(
        canister_state
            .system_state
            .wasm_chunk_store
            .page_map()
            .should_flush()
    );

    let (before, after, _) = test_flush_checkpoint_ops_and_page_maps(canister_state);

    // `CanisterState` was mutated.
    assert!(!std::ptr::eq(before.as_ref(), after.as_ref()));

    // Unflushed delta was stripped.
    assert!(
        !after
            .system_state
            .wasm_chunk_store
            .page_map()
            .should_flush()
    );
}

#[test]
fn flush_checkpoint_ops_and_page_maps_strips_execution_state_memories() {
    let mut canister_state = make_canister_state_with_no_page_map_delta();

    let wasm_memory = one_page_of(1);
    let stable_memory = one_page_of(2);
    let execution_state = ExecutionState::new(
        WasmBinary::new(empty_wasm()),
        None,
        ExportedFunctions::new(BTreeSet::new()),
        wasm_memory,
        stable_memory,
        vec![],
        WasmMetadata::default(),
    );
    assert!(execution_state.wasm_memory.page_map.should_flush());
    assert!(execution_state.stable_memory.page_map.should_flush());
    canister_state.execution_state = Some(execution_state);

    let (before, after, _) = test_flush_checkpoint_ops_and_page_maps(canister_state);

    // `CanisterState` was mutated.
    assert!(!std::ptr::eq(before.as_ref(), after.as_ref()));

    // Unflushed delta was stripped.
    let execution_state = after.execution_state.as_ref().unwrap();
    assert!(!execution_state.wasm_memory.page_map.should_flush());
    assert!(!execution_state.stable_memory.page_map.should_flush());
}

#[test]
fn flush_checkpoint_ops_and_page_maps_strips_snapshot_page_maps() {
    let mut canister_state = make_canister_state_with_no_page_map_delta();

    let snapshot = make_test_snapshot(true, true, true);
    assert!(snapshot.chunk_store().page_map().should_flush());
    assert!(
        snapshot
            .execution_snapshot()
            .wasm_memory
            .page_map
            .should_flush()
    );
    assert!(
        snapshot
            .execution_snapshot()
            .stable_memory
            .page_map
            .should_flush()
    );

    let snapshot_id = SnapshotId::from((canister_state.canister_id(), 1));
    let mut snapshots = BTreeMap::new();
    snapshots.insert(snapshot_id, Arc::new(snapshot));
    canister_state.canister_snapshots = CanisterSnapshots::new(snapshots);

    let (before, after, _) = test_flush_checkpoint_ops_and_page_maps(canister_state);

    // `CanisterState` was mutated.
    assert!(!std::ptr::eq(before.as_ref(), after.as_ref()));

    // Unflushed delta was stripped.
    let snapshot = after.canister_snapshots.get(snapshot_id).unwrap();
    assert!(!snapshot.chunk_store().page_map().should_flush());
    assert!(
        !snapshot
            .execution_snapshot()
            .wasm_memory
            .page_map
            .should_flush()
    );
    assert!(
        !snapshot
            .execution_snapshot()
            .stable_memory
            .page_map
            .should_flush()
    );
}

#[test]
fn flush_checkpoint_ops_and_page_maps_handles_mixed_canisters() {
    let clean_id = canister_test_id(10);
    let dirty_id = canister_test_id(20);

    let mut clean_canister = new_canister_state(
        clean_id,
        user_test_id(24).get(),
        INITIAL_CYCLES,
        NumSeconds::from(100_000),
    );
    // Pretend that we just flushed the canister's Wasm chunk store page map.
    clean_canister
        .system_state
        .wasm_chunk_store
        .page_map_mut()
        .strip_unflushed_delta();

    let mut dirty_canister = new_canister_state(
        dirty_id,
        user_test_id(24).get(),
        INITIAL_CYCLES,
        NumSeconds::from(100_000),
    );
    dirty_canister
        .system_state
        .wasm_chunk_store
        .page_map_mut()
        .update(&[(PageIndex::from(0), &[1_u8; PAGE_SIZE])]);

    let mut state = ReplicatedState::new(subnet_test_id(1), SubnetType::Application);
    state.put_canister_state(clean_canister);
    state.put_canister_state(dirty_canister);

    // Clone the `Arc<CanisterStates>` before, so that any `Arc::make_mut()` call
    // would result in cloning the underlying `CanisterState` (and a new pointer).
    let clean_before = state.canister_state_arc(&clean_id).unwrap();
    let dirty_before = state.canister_state_arc(&dirty_id).unwrap();

    let _pagemap_ops = call_flush_checkpoint_ops_and_page_maps(&mut state);

    let clean_after = state.canister_state_arc(&clean_id).unwrap();
    let dirty_after = state.canister_state_arc(&dirty_id).unwrap();

    // Clean canister was not mutated.
    assert!(std::ptr::eq(clean_before.as_ref(), clean_after.as_ref()));
    // Dirty canister was mutated.
    assert!(!std::ptr::eq(dirty_before.as_ref(), dirty_after.as_ref()));

    // No delta to flush.
    assert!(
        !state
            .canister_state(&clean_id)
            .unwrap()
            .system_state
            .wasm_chunk_store
            .page_map()
            .should_flush()
    );
    assert!(
        !state
            .canister_state(&dirty_id)
            .unwrap()
            .system_state
            .wasm_chunk_store
            .page_map()
            .should_flush()
    );
}
