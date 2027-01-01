use assert_matches::assert_matches;
use ic_base_types::{CanisterId, NumBytes, NumSeconds, PrincipalId, SubnetId};
use ic_btc_replica_types::{
    BitcoinAdapterResponse, BitcoinAdapterResponseWrapper, BitcoinReject,
    GetSuccessorsRequestInitial, GetSuccessorsResponseComplete, Network, SendTransactionRequest,
    SendTransactionResponse,
};
use ic_error_types::RejectCode;
use ic_management_canister_types_private::{
    BitcoinGetSuccessorsResponse, CanisterChange, CanisterChangeDetails, CanisterChangeOrigin,
    CanisterIdRecord, EcdsaCurve, EcdsaKeyId, EmptyBlob, Method as Ic00Method, Payload as _,
};
use ic_registry_routing_table::{CANISTER_IDS_PER_SUBNET, CanisterIdRange, RoutingTable};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::{
    CallContext, CallOrigin, CanisterPriority, CanisterQueues, CanisterState, ExecutionTask,
    IngressHistoryState, InputSource, OutputRequest, RefundPool, ReplicatedState, SchedulerState,
    StateError, SystemMetadata, SystemState,
    canister_state::{
        canister_snapshots::{CanisterSnapshot, CanisterSnapshots},
        execution_state::{CustomSection, CustomSectionType, WasmMetadata},
    },
    metadata_state::{
        UnflushedCheckpointOp,
        subnet_call_context_manager::{
            BitcoinGetSuccessorsContext, BitcoinSendTransactionInternalContext, EcdsaArguments,
            InstallCodeCallId, SignWithThresholdContext, StopCanisterCall, SubnetCallContext,
            ThresholdArguments,
        },
        testing::{NetworkTopologyTesting, SystemMetadataTesting},
    },
    replicated_state::{
        MemoryTaken, PeekableOutputIterator, ReplicatedStateMessageRouting,
        testing::ReplicatedStateTesting,
    },
    testing::{
        CanisterQueuesTesting, FakeDropMessageMetrics, OutputRequestBuilder, SystemStateTesting,
    },
};
use ic_test_utilities_state::{ExecutionStateBuilder, arb_replicated_state_with_output_queues};
use ic_test_utilities_types::ids::{SUBNET_1, canister_test_id, message_test_id, user_test_id};
use ic_test_utilities_types::messages::IngressBuilder;
use ic_test_utilities_types::messages::{RequestBuilder, ResponseBuilder};
use ic_types::batch::{ConsensusResponse, RawQueryStats};
use ic_types::ingress::{IngressState, IngressStatus};
use ic_types::messages::{
    CallbackId, CanisterCall, CanisterMessage, CanisterMessageOrTask,
    MAX_INTER_CANISTER_PAYLOAD_IN_BYTES, MAX_RESPONSE_COUNT_BYTES, NO_DEADLINE, Payload, Refund,
    RejectContext, Request, RequestMetadata, RequestOrResponse, Response, SubnetMessage,
};
use ic_types::time::{CoarseTime, UNIX_EPOCH};
use ic_types::xnet::StreamIndex;
use ic_types::{CountBytes, ExecutionRound, Height, MemoryAllocation, SnapshotId, Time};
use ic_types_cycles::{
    CanisterCyclesCostSchedule, CompoundCycles, Cycles, CyclesUseCase, Instructions, Memory,
    NominalCycles, NominalCyclesTesting,
};
use maplit::btreemap;
use proptest::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;
use std::sync::Arc;
use strum::IntoEnumIterator;

const SUBNET_ID: SubnetId = SubnetId::new(PrincipalId::new(29, [0xfc; 29]));
const CANISTER_ID: CanisterId = CanisterId::from_u64(42);
const OTHER_CANISTER_ID: CanisterId = CanisterId::from_u64(13);
const SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY: i64 = i64::MAX / 2;
const SOME_DEADLINE: CoarseTime = CoarseTime::from_secs_since_unix_epoch(1);

fn request_from(canister_id: CanisterId) -> Request {
    RequestBuilder::default()
        .sender(canister_id)
        .receiver(CANISTER_ID)
        .build()
}

fn best_effort_request_from(canister_id: CanisterId) -> Request {
    RequestBuilder::default()
        .sender(canister_id)
        .receiver(CANISTER_ID)
        .deadline(SOME_DEADLINE)
        .build()
}

fn request_to(canister_id: CanisterId) -> Request {
    RequestBuilder::default()
        .sender(CANISTER_ID)
        .receiver(canister_id)
        .build()
}

fn best_effort_request_to(canister_id: CanisterId) -> Request {
    RequestBuilder::default()
        .sender(CANISTER_ID)
        .receiver(canister_id)
        .deadline(SOME_DEADLINE)
        .build()
}

fn response_from(canister_id: CanisterId) -> Response {
    ResponseBuilder::default()
        .respondent(canister_id)
        .originator(CANISTER_ID)
        .build()
}

fn response_to(canister_id: CanisterId) -> Response {
    ResponseBuilder::default()
        .respondent(CANISTER_ID)
        .originator(canister_id)
        .build()
}

fn best_effort_response_to(canister_id: CanisterId) -> Response {
    ResponseBuilder::default()
        .respondent(CANISTER_ID)
        .originator(canister_id)
        .deadline(SOME_DEADLINE)
        .build()
}

fn time_out_messages(state: &mut ReplicatedState) -> usize {
    let metrics = FakeDropMessageMetrics::default();
    state.time_out_messages(&metrics);
    metrics.timed_out_messages.borrow().values().sum()
}

/// Fixture using `SUBNET_ID` as its own subnet ID and `CANISTER_ID` as the ID
/// for the model canister used to send requests (responses) to and from.
/// Such messages are generated by the functions `request_from` et. al.
struct ReplicatedStateFixture {
    state: ReplicatedState,
}

impl ReplicatedStateFixture {
    fn new() -> ReplicatedStateFixture {
        Self::with_canisters(&[CANISTER_ID])
    }

    pub fn with_canisters(canister_ids: &[CanisterId]) -> ReplicatedStateFixture {
        Self::with_wasm_metadata(canister_ids, WasmMetadata::new(BTreeMap::new()))
    }

    pub fn with_wasm_metadata(
        canister_ids: &[CanisterId],
        wasm_metadata: WasmMetadata,
    ) -> ReplicatedStateFixture {
        let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
        for canister_id in canister_ids {
            let scheduler_state = SchedulerState::default();
            let system_state = SystemState::new_running_for_testing(
                *canister_id,
                user_test_id(24).get(),
                Cycles::new(1 << 36),
                NumSeconds::from(100_000),
            );
            let execution_state = ExecutionStateBuilder::default()
                .with_wasm_metadata(wasm_metadata.clone())
                .build();
            state.put_canister_state(CanisterState::new(
                system_state,
                Some(execution_state),
                scheduler_state,
                CanisterSnapshots::default(),
            ));
        }
        ReplicatedStateFixture { state }
    }

    fn push_input(
        &mut self,
        msg: RequestOrResponse,
    ) -> Result<bool, (StateError, RequestOrResponse)> {
        self.state.push_input(
            msg,
            &mut SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY.clone(),
        )
    }

    fn pop_input(&mut self) -> Option<CanisterMessage> {
        self.state
            .canister_state_make_mut(&CANISTER_ID)
            .unwrap()
            .pop_input()
    }

    fn push_output_request(
        &mut self,
        request: OutputRequest,
        time: Time,
    ) -> Result<CallbackId, StateError> {
        self.state
            .canister_state_make_mut(&CANISTER_ID)
            .unwrap()
            .push_output_request(request, time)
    }

    fn push_output_response(&mut self, response: Response) {
        self.state
            .canister_state_make_mut(&CANISTER_ID)
            .unwrap()
            .push_output_response(response.into());
    }

    fn pop_output(&mut self) -> Option<RequestOrResponse> {
        self.state
            .canister_state_make_mut(&CANISTER_ID)
            .unwrap()
            .output_into_iter()
            .pop()
    }

    /// Push the message to a stream.
    fn push_to_stream(&mut self, msgs: Vec<RequestOrResponse>) {
        let mut streams = self.state.take_streams();
        for msg in msgs.into_iter() {
            streams.entry(SUBNET_ID).or_default().push(msg.into());
        }
        self.state.put_streams(streams);
    }

    /// Discard the next `count` messages from the same stream as `push_to_stream` uses.
    fn discard_from_stream(&mut self, count: u64) {
        let mut streams = self.state.take_streams();
        let stream = streams.entry(SUBNET_ID).or_default();
        let old_begin = stream.messages_begin();
        stream.discard_messages_before(StreamIndex::from(old_begin.get() + count), &vec![].into());
        self.state.put_streams(streams);
    }

    fn stop_canister(&mut self) {
        let mut msg = CanisterCall::Ingress(Arc::new(
            IngressBuilder::new().method_name("stop_canister").build(),
        ));
        let call_id = self
            .state
            .metadata
            .subnet_call_context_manager
            .push_stop_canister_call(StopCanisterCall {
                call: msg.clone(),
                effective_canister_id: CANISTER_ID,
                time: self.state.time(),
            });
        let canister = self.state.canister_state_make_mut(&CANISTER_ID).unwrap();
        canister.system_state.begin_stopping(&mut msg, call_id);
        assert!(canister.system_state.try_stop_canister(|_| false).0);
    }

    fn memory_taken(&self) -> MemoryTaken {
        self.state.memory_taken()
    }

    fn guaranteed_response_message_memory_taken(&self) -> NumBytes {
        self.state.guaranteed_response_message_memory_taken()
    }

    fn best_effort_message_memory_taken(&self) -> NumBytes {
        self.state.best_effort_message_memory_taken()
    }

    fn remote_subnet_input_schedule(&self, canister: &CanisterId) -> &VecDeque<CanisterId> {
        self.state
            .canister_state(canister)
            .unwrap()
            .system_state
            .queues()
            .remote_sender_schedule()
    }

    fn local_subnet_input_schedule(&self, canister: &CanisterId) -> &VecDeque<CanisterId> {
        self.state
            .canister_state(canister)
            .unwrap()
            .system_state
            .queues()
            .local_sender_schedule()
    }

    fn time_out_messages(&mut self) -> usize {
        time_out_messages(&mut self.state)
    }

    fn enforce_best_effort_message_limit(&mut self, limit: NumBytes) -> (usize, NumBytes) {
        let metrics = FakeDropMessageMetrics::default();
        self.state
            .enforce_best_effort_message_limit(limit, &metrics);
        let shed_messages = metrics.shed_messages.borrow().values().sum();
        let shed_message_bytes: usize = metrics.shed_message_bytes.borrow().values().sum();
        (shed_messages, (shed_message_bytes as u64).into())
    }

    fn canister_balance(&self, canister_id: &CanisterId) -> Option<Cycles> {
        self.state
            .canister_state(canister_id)?
            .system_state
            .balance()
            .into()
    }

    fn take_all_refunds(&mut self) -> Vec<Refund> {
        let mut refunds = Vec::with_capacity(self.state.refunds().len());
        self.state.take_refunds(|refund| {
            refunds.push(*refund);
            true
        });
        assert!(self.state.refunds().is_empty());
        refunds
    }
}

fn assert_execution_memory_taken(total_memory_usage: usize, fixture: &ReplicatedStateFixture) {
    assert_eq!(
        total_memory_usage as u64,
        fixture.memory_taken().execution().get()
    );
}

fn assert_message_memory_taken(
    guaranteed_response_memory_usage: usize,
    best_effort_memory_usage: usize,
    fixture: &ReplicatedStateFixture,
) {
    let guaranteed_response_memory_usage = guaranteed_response_memory_usage as u64;
    let best_effort_memory_usage = best_effort_memory_usage as u64;
    assert_eq!(
        guaranteed_response_memory_usage,
        fixture.memory_taken().guaranteed_response_messages().get()
    );
    assert_eq!(
        guaranteed_response_memory_usage,
        fixture.guaranteed_response_message_memory_taken().get()
    );
    assert_eq!(
        best_effort_memory_usage,
        fixture.memory_taken().best_effort_messages().get()
    );
    assert_eq!(
        best_effort_memory_usage,
        fixture.best_effort_message_memory_taken().get()
    );
    assert_eq!(
        guaranteed_response_memory_usage + best_effort_memory_usage,
        fixture.memory_taken().messages_total().get()
    );
}

fn assert_canister_history_memory_taken(
    canister_history_memory_usage: usize,
    fixture: &ReplicatedStateFixture,
) {
    assert_eq!(
        canister_history_memory_usage as u64,
        fixture.memory_taken().canister_history().get(),
    );
}

fn assert_wasm_custom_sections_memory_taken(
    wasm_custom_sections_memory_usage: u64,
    fixture: &ReplicatedStateFixture,
) {
    assert_eq!(
        wasm_custom_sections_memory_usage,
        fixture.memory_taken().wasm_custom_sections().get()
    );
}

fn assert_subnet_available_guaranteed_response_memory(
    initial_available_guaranteed_response_memory: i64,
    guaranteed_response_memory_usage: usize,
    actual: i64,
) {
    assert_eq!(
        initial_available_guaranteed_response_memory - guaranteed_response_memory_usage as i64,
        actual
    );
}

#[test]
fn memory_taken_by_canister_queues() {
    let mut fixture = ReplicatedStateFixture::new();
    let mut subnet_available_guaranteed_response_memory =
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY;

    // Zero memory used initially.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(0, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Push a request into a canister input queue.
    assert!(
        fixture
            .state
            .push_input(
                request_from(OTHER_CANISTER_ID).into(),
                &mut subnet_available_guaranteed_response_memory,
            )
            .unwrap()
    );

    // Reserved memory for one response.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
    assert_subnet_available_guaranteed_response_memory(
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY,
        MAX_RESPONSE_COUNT_BYTES,
        subnet_available_guaranteed_response_memory,
    );

    // Pop input request.
    assert!(fixture.pop_input().is_some());

    // Unchanged memory usage.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Push a response into the output queue.
    let response = response_to(OTHER_CANISTER_ID);
    fixture.push_output_response(response.clone());

    // Memory used by response only.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(response.count_bytes(), 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Push a best-effort request into a canister input queue.
    let request = best_effort_request_from(OTHER_CANISTER_ID);
    assert!(
        fixture
            .state
            .push_input(
                request.clone().into(),
                &mut subnet_available_guaranteed_response_memory
            )
            .unwrap()
    );

    // Best-effort memory used by the response (no reservation).
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(response.count_bytes(), request.count_bytes(), &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
    assert_subnet_available_guaranteed_response_memory(
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY,
        MAX_RESPONSE_COUNT_BYTES,
        subnet_available_guaranteed_response_memory,
    );

    // Pop input request.
    assert!(fixture.pop_input().is_some());

    // Zero best-effort memory usage.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(response.count_bytes(), 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
}

#[test]
fn memory_taken_by_subnet_queues() {
    let mut fixture = ReplicatedStateFixture::new();
    let mut subnet_available_guaranteed_response_memory =
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY;

    // Zero memory used initially.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(0, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Push a guaranteed resoibse request into the subnet input queues.
    assert!(
        fixture
            .state
            .push_input(
                request_to(SUBNET_ID.into()).into(),
                &mut subnet_available_guaranteed_response_memory,
            )
            .unwrap()
    );

    // Reserved memory for one response.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
    assert_subnet_available_guaranteed_response_memory(
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY,
        MAX_RESPONSE_COUNT_BYTES,
        subnet_available_guaranteed_response_memory,
    );

    // Pop subnet input request.
    assert!(fixture.state.pop_subnet_input().is_some());

    // Unchanged memory usage.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Push a response into the subnet output queues.
    let response = response_from(SUBNET_ID.into());
    fixture
        .state
        .push_subnet_output_response(response.clone().into());

    // Memory used by response only.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(response.count_bytes(), 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Push a best-effort request into the subnet input queues.
    let request = best_effort_request_to(SUBNET_ID.into());
    assert!(
        fixture
            .state
            .push_input(
                request.clone().into(),
                &mut subnet_available_guaranteed_response_memory
            )
            .unwrap()
    );

    // Best-effort memory used by the response (no reservation).
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(response.count_bytes(), request.count_bytes(), &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
    assert_subnet_available_guaranteed_response_memory(
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY,
        MAX_RESPONSE_COUNT_BYTES,
        subnet_available_guaranteed_response_memory,
    );

    // Pop subnet input request.
    assert!(fixture.state.pop_subnet_input().is_some());

    // Zero best-effort memory usage.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(response.count_bytes(), 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
}

#[test]
fn memory_taken_by_wasm_custom_sections() {
    let mut custom_sections: BTreeMap<String, CustomSection> = BTreeMap::new();
    custom_sections.insert(
        String::from("candid"),
        CustomSection::new(CustomSectionType::Private, vec![0; 10 * 1024]),
    );
    let wasm_metadata = WasmMetadata::new(custom_sections);
    let wasm_metadata_memory = wasm_metadata.memory_usage();

    let mut fixture = ReplicatedStateFixture::with_wasm_metadata(&[CANISTER_ID], wasm_metadata);
    let mut subnet_available_guaranteed_response_memory =
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY;

    // Only memory for wasm custom sections is used initially.
    assert_execution_memory_taken(wasm_metadata_memory.get() as usize, &fixture);
    assert_wasm_custom_sections_memory_taken(wasm_metadata_memory.get(), &fixture);

    // Push a request into a canister input queue.
    assert!(
        fixture
            .state
            .push_input(
                request_from(OTHER_CANISTER_ID).into(),
                &mut subnet_available_guaranteed_response_memory,
            )
            .unwrap()
    );

    // Reserved memory for one response.
    assert_execution_memory_taken(wasm_metadata_memory.get() as usize, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(wasm_metadata_memory.get(), &fixture);
    assert_subnet_available_guaranteed_response_memory(
        SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY,
        MAX_RESPONSE_COUNT_BYTES,
        subnet_available_guaranteed_response_memory,
    );
}

#[test]
fn memory_taken_by_canister_history() {
    let mut fixture = ReplicatedStateFixture::with_wasm_metadata(
        &[CANISTER_ID],
        WasmMetadata::new(BTreeMap::new()),
    );

    // No memory is used initially.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(0, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Memory for two canister changes.
    let canister_history_memory: usize =
        2 * (size_of::<CanisterChange>() + 2 * size_of::<PrincipalId>());

    // Push two canister changes into canister history.
    let canister_state = fixture.state.canister_state_make_mut(&CANISTER_ID).unwrap();
    canister_state.system_state.add_canister_change(
        Time::from_nanos_since_unix_epoch(0),
        CanisterChangeOrigin::from_user(user_test_id(42).get()),
        CanisterChangeDetails::canister_creation(
            vec![canister_test_id(777).get(), user_test_id(42).get()],
            None,
        ),
    );
    canister_state.system_state.add_canister_change(
        Time::from_nanos_since_unix_epoch(16),
        CanisterChangeOrigin::from_user(user_test_id(123).get()),
        CanisterChangeDetails::controllers_change(vec![
            canister_test_id(0).get(),
            canister_test_id(1).get(),
        ]),
    );
    assert_execution_memory_taken(canister_history_memory, &fixture);
    assert_canister_history_memory_taken(canister_history_memory, &fixture);

    // Test small fixed memory allocation.
    let canister_state = fixture.state.canister_state_make_mut(&CANISTER_ID).unwrap();
    canister_state.system_state.memory_allocation = MemoryAllocation::from(NumBytes::from(2));
    assert_execution_memory_taken(canister_history_memory, &fixture);
    assert_canister_history_memory_taken(canister_history_memory, &fixture);

    // Test large fixed memory allocation.
    let canister_state = fixture.state.canister_state_make_mut(&CANISTER_ID).unwrap();
    canister_state.system_state.memory_allocation = MemoryAllocation::from(NumBytes::from(888));
    assert_execution_memory_taken(888, &fixture);
    assert_canister_history_memory_taken(canister_history_memory, &fixture);

    // Reset canister memory allocation.
    let canister_state = fixture.state.canister_state_make_mut(&CANISTER_ID).unwrap();
    canister_state.system_state.memory_allocation = MemoryAllocation::default();

    // Test a system subnet.
    fixture.state.metadata.own_subnet_type = SubnetType::System;

    assert_execution_memory_taken(canister_history_memory, &fixture);
    assert_canister_history_memory_taken(canister_history_memory, &fixture);
}

#[test]
fn push_subnet_queues_input_respects_subnet_available_guaranteed_response_memory() {
    let mut fixture = ReplicatedStateFixture::new();
    let initial_available_guaranteed_response_memory = MAX_RESPONSE_COUNT_BYTES as i64;
    let mut subnet_available_guaranteed_response_memory =
        initial_available_guaranteed_response_memory;

    // Zero memory used initially.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(0, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);

    // Push a guarnteed response request into the subnet input queues.
    assert!(
        fixture
            .state
            .push_input(
                request_to(SUBNET_ID.into()).into(),
                &mut subnet_available_guaranteed_response_memory,
            )
            .unwrap()
    );

    // Reserved memory for one response.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
    assert_subnet_available_guaranteed_response_memory(
        initial_available_guaranteed_response_memory,
        MAX_RESPONSE_COUNT_BYTES,
        subnet_available_guaranteed_response_memory,
    );

    // Push a second guaranteed response request into the subnet input queues.
    let res = fixture.state.push_input(
        request_to(SUBNET_ID.into()).into(),
        &mut subnet_available_guaranteed_response_memory,
    );

    // No more memory for a second guaranteed response request.
    assert_eq!(
        Err((
            StateError::OutOfMemory {
                requested: (MAX_RESPONSE_COUNT_BYTES as u64).into(),
                available: 0.into()
            },
            request_to(SUBNET_ID.into()).into(),
        )),
        res
    );

    // Unchanged memory usage.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, 0, &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
    assert_eq!(0, subnet_available_guaranteed_response_memory);

    // Push a best-effort request into the subnet input queues.
    let request = best_effort_request_to(SUBNET_ID.into());
    assert!(
        fixture
            .state
            .push_input(
                request.clone().into(),
                &mut subnet_available_guaranteed_response_memory
            )
            .unwrap()
    );

    // Best-effort memory consumed by the request; otherwise, memory usage unchanged.
    assert_execution_memory_taken(0, &fixture);
    assert_message_memory_taken(MAX_RESPONSE_COUNT_BYTES, request.count_bytes(), &fixture);
    assert_canister_history_memory_taken(0, &fixture);
    assert_wasm_custom_sections_memory_taken(0, &fixture);
    assert_eq!(0, subnet_available_guaranteed_response_memory);
}

#[test]
fn push_input_queues_respects_local_remote_subnet() {
    let mut fixture = ReplicatedStateFixture::new();

    // Assert the queues are empty.
    assert!(fixture.pop_input().is_none());
    assert!(fixture.state.canister_state(&OTHER_CANISTER_ID).is_none());

    // Push message from the remote canister, should be in the remote subnet
    // queue.
    assert!(
        fixture
            .push_input(request_from(OTHER_CANISTER_ID).into())
            .unwrap()
    );
    assert_eq!(fixture.remote_subnet_input_schedule(&CANISTER_ID).len(), 1);

    // Push message from the local canister, should be in the local subnet queue.
    assert!(
        fixture
            .push_input(request_from(CANISTER_ID).into())
            .unwrap()
    );
    assert_eq!(fixture.local_subnet_input_schedule(&CANISTER_ID).len(), 1);

    // Push message from the local subnet, should be in the local subnet queue.
    assert!(
        fixture
            .push_input(request_from(CanisterId::unchecked_from_principal(SUBNET_ID.get())).into())
            .unwrap()
    );
    assert_eq!(fixture.local_subnet_input_schedule(&CANISTER_ID).len(), 2);
}

fn start_canister_request(target: CanisterId) -> Request {
    RequestBuilder::default()
        .sender(CANISTER_ID)
        .receiver(SUBNET_ID.into())
        .method_name(Ic00Method::StartCanister)
        .method_payload(CanisterIdRecord::from(target).encode())
        .build()
}

/// Pushes `request` into the subnet queues of `state` and pops it back out.
fn push_and_pop_subnet_request(state: &mut ReplicatedState, request: Arc<Request>) -> Arc<Request> {
    assert_eq!(
        state.push_input(
            RequestOrResponse::Request(request),
            &mut SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY.clone()
        ),
        Ok(true)
    );
    match state.pop_subnet_input() {
        Some(SubnetMessage::Request(request)) => request,
        msg => panic!("Expected a subnet request, got {msg:?}"),
    }
}

#[test]
fn subnet_queue_push_input_caches_effective_canister_id() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);

    // A request whose `Arc` is not shared (e.g. from an XNet stream slice) is
    // cached in place, without a copy.
    let target = canister_test_id(13);
    let request = Arc::new(start_canister_request(target));
    let request_ptr = Arc::as_ptr(&request);
    let inducted = push_and_pop_subnet_request(&mut state, request);
    assert_eq!(inducted.effective_canister_id, Some(Box::new(target)));
    assert_eq!(Arc::as_ptr(&inducted), request_ptr);

    // A request without an effective canister ID is not cached.
    let mut request = start_canister_request(target);
    request.method_payload = vec![1, 2, 3];
    let inducted = push_and_pop_subnet_request(&mut state, Arc::new(request));
    assert_eq!(inducted.effective_canister_id, None);
}

#[test]
fn subnet_queue_push_input_shared_request_already_cached_is_not_copied() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);

    // An already cached request whose `Arc` is shared (as it is with the loopback
    // stream).
    let target = canister_test_id(13);
    let mut request = start_canister_request(target);
    request.effective_canister_id = Some(Box::new(target));
    let request = Arc::new(request);

    let inducted = push_and_pop_subnet_request(&mut state, Arc::clone(&request));

    assert!(Arc::ptr_eq(&inducted, &request));
}

#[test]
fn subnet_queue_push_input_shared_request_not_cached_is_copied() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);

    // An uncached request whose `Arc` is shared.
    let target = canister_test_id(13);
    let request = Arc::new(start_canister_request(target));

    let inducted = push_and_pop_subnet_request(&mut state, Arc::clone(&request));

    // The inducted request was copied and cached; the shared one is unchanged.
    assert!(!Arc::ptr_eq(&inducted, &request));
    assert_eq!(inducted.effective_canister_id, Some(Box::new(target)));
    assert_eq!(request.effective_canister_id, None);
}

#[test]
fn subnet_queue_push_input_response() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);

    let response = response_to(SUBNET_ID.into());
    assert_eq!(
        state.push_input(
            response.clone().into(),
            &mut SUBNET_AVAILABLE_GUARANTEED_RESPONSE_MEMORY.clone()
        ),
        Err((
            StateError::non_matching_response(
                "Management canister does not accept canister responses",
                &response
            ),
            response.into()
        ))
    );
}

#[test]
fn insert_bitcoin_response_non_matching() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);

    assert_eq!(
        state.push_response_bitcoin(BitcoinAdapterResponse {
            response: BitcoinAdapterResponseWrapper::GetSuccessorsResponse(
                GetSuccessorsResponseComplete {
                    blocks: vec![],
                    next: vec![],
                },
            ),
            callback_id: 0,
        }),
        Err(StateError::BitcoinNonMatchingResponse { callback_id: 0 })
    );
}

fn push_get_successors_context(state: &mut ReplicatedState) -> CallbackId {
    state.metadata.subnet_call_context_manager.push_context(
        SubnetCallContext::BitcoinGetSuccessors(BitcoinGetSuccessorsContext {
            request: RequestBuilder::default().build(),
            payload: GetSuccessorsRequestInitial {
                network: Network::BitcoinRegtest,
                anchor: vec![],
                processed_block_hashes: vec![],
            },
            time: UNIX_EPOCH,
        }),
    )
}

fn push_send_transaction_context(state: &mut ReplicatedState) -> CallbackId {
    state.metadata.subnet_call_context_manager.push_context(
        SubnetCallContext::BitcoinSendTransactionInternal(BitcoinSendTransactionInternalContext {
            request: RequestBuilder::default().build(),
            payload: SendTransactionRequest {
                network: Network::BitcoinRegtest,
                transaction: vec![],
            },
            time: UNIX_EPOCH,
        }),
    )
}

fn bitcoin_reject() -> BitcoinReject {
    BitcoinReject {
        message: "Request failed with error.".to_string(),
        reject_code: RejectCode::SysTransient,
    }
}

fn bitcoin_reject_payload() -> Payload {
    let reject = bitcoin_reject();
    Payload::Reject(RejectContext::new(reject.reject_code, reject.message))
}

fn get_successors_response() -> BitcoinAdapterResponseWrapper {
    BitcoinAdapterResponseWrapper::GetSuccessorsResponse(GetSuccessorsResponseComplete {
        blocks: vec![],
        next: vec![],
    })
}

fn send_transaction_response() -> BitcoinAdapterResponseWrapper {
    BitcoinAdapterResponseWrapper::SendTransactionResponse(SendTransactionResponse {})
}

fn send_transaction_reject() -> BitcoinAdapterResponseWrapper {
    BitcoinAdapterResponseWrapper::SendTransactionReject(bitcoin_reject())
}

fn get_successors_reject() -> BitcoinAdapterResponseWrapper {
    BitcoinAdapterResponseWrapper::GetSuccessorsReject(bitcoin_reject())
}

/// Pushes `response` for `callback_id` and asserts that it is the only response
/// in the consensus queue, with the given `payload`.
fn assert_bitcoin_response_accepted(
    state: &mut ReplicatedState,
    response: BitcoinAdapterResponseWrapper,
    callback_id: CallbackId,
    payload: Payload,
) {
    state
        .push_response_bitcoin(BitcoinAdapterResponse {
            response,
            callback_id: callback_id.get(),
        })
        .unwrap();
    assert_eq!(
        state.consensus_queue,
        vec![ConsensusResponse::new(callback_id, payload)]
    );
}

/// Asserts that pushing `response` for `callback_id` is rejected and changes
/// neither the consensus queue nor the stored `get_successors` follow-ups.
fn assert_bitcoin_response_rejected(
    state: &mut ReplicatedState,
    response: BitcoinAdapterResponseWrapper,
    callback_id: CallbackId,
) {
    let follow_ups_before = state
        .metadata
        .bitcoin_get_successors_follow_up_responses
        .clone();
    assert_eq!(
        state.push_response_bitcoin(BitcoinAdapterResponse {
            response,
            callback_id: callback_id.get(),
        }),
        Err(StateError::BitcoinNonMatchingResponse {
            callback_id: callback_id.get()
        })
    );
    assert!(state.consensus_queue.is_empty());
    assert_eq!(
        state.metadata.bitcoin_get_successors_follow_up_responses,
        follow_ups_before
    );
}

#[test]
fn insert_bitcoin_response() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
    push_send_transaction_context(&mut state);
    let callback_id = push_get_successors_context(&mut state);

    assert_bitcoin_response_accepted(
        &mut state,
        get_successors_response(),
        callback_id,
        Payload::Data(
            BitcoinGetSuccessorsResponse::Complete(GetSuccessorsResponseComplete {
                blocks: vec![],
                next: vec![],
            })
            .encode(),
        ),
    );
}

#[test]
fn insert_bitcoin_get_successor_reject_response() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
    push_send_transaction_context(&mut state);
    let callback_id = push_get_successors_context(&mut state);

    assert_bitcoin_response_accepted(
        &mut state,
        get_successors_reject(),
        callback_id,
        bitcoin_reject_payload(),
    );
}

#[test]
fn insert_bitcoin_send_transaction_reject_response() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
    push_get_successors_context(&mut state);
    let callback_id = push_send_transaction_context(&mut state);

    assert_bitcoin_response_accepted(
        &mut state,
        send_transaction_reject(),
        callback_id,
        bitcoin_reject_payload(),
    );
}

#[test]
fn insert_bitcoin_send_transaction_response() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
    push_get_successors_context(&mut state);
    let callback_id = push_send_transaction_context(&mut state);

    assert_bitcoin_response_accepted(
        &mut state,
        send_transaction_response(),
        callback_id,
        Payload::Data(EmptyBlob.encode()),
    );
}

#[test]
fn insert_bitcoin_response_without_pending_context_is_rejected() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);

    for response in [
        get_successors_response(),
        send_transaction_response(),
        send_transaction_reject(),
        get_successors_reject(),
    ] {
        assert_bitcoin_response_rejected(&mut state, response, CallbackId::new(0));
    }
}

#[test]
fn insert_bitcoin_response_for_sign_with_threshold_context_is_rejected() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
    let callback_id = state.metadata.subnet_call_context_manager.push_context(
        SubnetCallContext::SignWithThreshold(SignWithThresholdContext {
            request: RequestBuilder::default().build_arc(),
            args: ThresholdArguments::Ecdsa(EcdsaArguments {
                key_id: EcdsaKeyId {
                    curve: EcdsaCurve::Secp256k1,
                    name: "key_1".to_string(),
                },
                message_hash: [0; 32],
                pre_signature: None,
            }),
            derivation_path: Arc::new(vec![]),
            batch_time: UNIX_EPOCH,
            nonce: None,
        }),
    );

    // A Bitcoin adapter response must not resolve a pending signature request.
    for response in [
        get_successors_response(),
        send_transaction_response(),
        send_transaction_reject(),
        get_successors_reject(),
    ] {
        assert_bitcoin_response_rejected(&mut state, response, callback_id);
    }
}

#[test]
fn insert_bitcoin_response_for_other_bitcoin_request_type_is_rejected() {
    let mut state = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
    let get_successors_id = push_get_successors_context(&mut state);
    let send_transaction_id = push_send_transaction_context(&mut state);

    assert_bitcoin_response_rejected(&mut state, send_transaction_response(), get_successors_id);
    assert_bitcoin_response_rejected(&mut state, send_transaction_reject(), get_successors_id);
    assert_bitcoin_response_rejected(&mut state, get_successors_response(), send_transaction_id);
    assert_bitcoin_response_rejected(&mut state, get_successors_reject(), send_transaction_id);
}

#[test]
fn time_out_messages_updates_subnet_input_schedules_correctly() {
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_ID, OTHER_CANISTER_ID]);

    // Enqueue 3 outgoing requests from `CANISTER_ID`:
    // - one to self.
    // - one to a another local canister.
    // - one to a remote canister.
    let remote_canister_id = CanisterId::from_u64(123);
    for receiver in [CANISTER_ID, OTHER_CANISTER_ID, remote_canister_id] {
        let request = OutputRequestBuilder::default()
            .sender(CANISTER_ID)
            .receiver(receiver)
            .payment(Cycles::new(13))
            .deadline(SOME_DEADLINE)
            .build();
        fixture.push_output_request(request, UNIX_EPOCH).unwrap();
    }

    // Time out everything, then check that subnet input schedules are as expected.
    fixture.state.metadata.batch_time = Time::from_nanos_since_unix_epoch(u64::MAX);
    assert_eq!(3, fixture.time_out_messages());
    assert!(fixture.state.refunds().is_empty());

    assert_eq!(2, fixture.local_subnet_input_schedule(&CANISTER_ID).len());
    for canister_id in [CANISTER_ID, OTHER_CANISTER_ID] {
        assert!(
            fixture
                .local_subnet_input_schedule(&CANISTER_ID)
                .contains(&canister_id)
        );
    }
    assert_eq!(
        fixture.remote_subnet_input_schedule(&CANISTER_ID),
        &VecDeque::from(vec![remote_canister_id])
    );
}

#[test]
fn time_out_messages_generates_refunds() {
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_ID, OTHER_CANISTER_ID]);
    let remote_canister_id = CanisterId::from_u64(123);

    // Enqueue an inbound best-effort request from `remote_canister_id`.
    let request = Request {
        payment: Cycles::new(13),
        ..best_effort_request_from(remote_canister_id)
    };
    assert_eq!(Ok(true), fixture.push_input(request.into()));

    // Time it out.
    fixture.state.metadata.batch_time = Time::from_nanos_since_unix_epoch(u64::MAX);
    assert_eq!(1, fixture.time_out_messages());

    // Check that a refund to `remote_canister_id` was generated.
    assert_eq!(
        [Refund::anonymous(remote_canister_id, Cycles::new(13))],
        *fixture.take_all_refunds()
    );
}

#[test]
fn time_out_messages_in_subnet_queues() {
    let mut fixture = ReplicatedStateFixture::new();

    // Enqueue 2 incoming best-effort requests for `SUBNET_ID`.
    for i in 0..2 {
        let request = Request {
            deadline: CoarseTime::from_secs_since_unix_epoch(1000 + i as u32),
            payment: Cycles::new(13),
            ..best_effort_request_to(SUBNET_ID.into())
        };
        assert!(fixture.push_input(request.into()).unwrap());
    }

    // Time out the first request.
    let second_request_deadline = CoarseTime::from_secs_since_unix_epoch(1001);
    fixture.state.metadata.batch_time = second_request_deadline.into();
    assert_eq!(1, fixture.time_out_messages());
    assert_eq!(
        [Refund::anonymous(CANISTER_ID, Cycles::new(13))],
        *fixture.take_all_refunds()
    );

    // Second request should still be in the queue.
    assert_matches!(
        fixture.state.pop_subnet_input(),
        Some(SubnetMessage::Request(request)) if request.deadline == second_request_deadline
    );
    assert_eq!(None, fixture.state.pop_subnet_input());
}

#[test]
fn enforce_best_effort_message_limit() {
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_ID, OTHER_CANISTER_ID]);

    // Enqueue 4 best-effort incoming requests of increasing sizes for
    // `CANISTER_ID`, `OTHER_CANISTER_ID` and `own_subnet_id` (i.e. subnet queues).
    let own_subnet_id = CanisterId::from(fixture.state.metadata.own_subnet_id);
    let mut message_sizes = Vec::new();
    for (i, receiver) in [CANISTER_ID, OTHER_CANISTER_ID, CANISTER_ID, own_subnet_id]
        .iter()
        .enumerate()
    {
        let request = Request {
            method_name: String::from_utf8(vec![b'x'; i * 10 + 1]).unwrap(),
            payment: Cycles::new(1 << i),
            ..best_effort_request_to(*receiver)
        };
        message_sizes.push(NumBytes::from(request.count_bytes() as u64));
        assert!(fixture.push_input(request.into()).unwrap());
    }

    assert_eq!(
        (0, 0.into()),
        fixture.enforce_best_effort_message_limit(u64::MAX.into()),
    );
    assert!(fixture.state.refunds().is_empty());

    let best_effort_memory_usage = fixture.state.best_effort_message_memory_taken();
    assert_eq!(
        (0, 0.into()),
        fixture.enforce_best_effort_message_limit(best_effort_memory_usage),
    );
    assert!(fixture.state.refunds().is_empty());

    // Enforce a limit equal to the mean message size. This should shed everything
    // but the first message we enqueued.
    let mean_message_size = best_effort_memory_usage / 4;
    assert_eq!(
        (3, message_sizes[1] + message_sizes[2] + message_sizes[3]),
        fixture.enforce_best_effort_message_limit(mean_message_size),
    );
    let expected_refunds = [Refund::anonymous(
        CANISTER_ID,
        Cycles::new((1 << 1) + (1 << 2) + (1 << 3)),
    )];
    assert_eq!(expected_refunds, *fixture.take_all_refunds());

    // A second identical call should be a no-op.
    assert_eq!(
        (0, 0.into()),
        fixture.enforce_best_effort_message_limit(mean_message_size),
    );
    assert!(fixture.state.refunds().is_empty());

    // Pop the remaining message.
    assert!(fixture.pop_input().is_some());

    // There should now be no more inbound or outbound messages left.
    assert!(fixture.pop_input().is_none());
    assert!(fixture.state.output_into_iter().next().is_none());
}

#[test]
fn push_best_effort_response_for_non_existent_canister_succeeds() {
    // A replicated state with no canisters installed.
    let mut fixture = ReplicatedStateFixture::with_canisters(&[]);

    // Pushing a guaranteed response fails.
    let response = response_to(CANISTER_ID);
    assert!(fixture.push_input(response.into()).is_err());

    // Pushing a best-effort response succeeds (i.e. dropped silently).
    let mut best_effort_response = response_to(CANISTER_ID);
    best_effort_response.deadline = SOME_DEADLINE;
    assert_eq!(Ok(false), fixture.push_input(best_effort_response.into()));
}

#[test]
fn split() {
    // We will be splitting subnet A into A' and B.
    const SUBNET_A: SubnetId = SUBNET_ID;
    const SUBNET_B: SubnetId = SUBNET_1;

    const CANISTER_1: CanisterId = CANISTER_ID;
    const CANISTER_2: CanisterId = OTHER_CANISTER_ID;
    const CANISTERS: [CanisterId; 2] = [CANISTER_1, CANISTER_2];

    // Retain `CANISTER_1` on `SUBNET_A`, migrate `CANISTER_2` to `SUBNET_B`.
    let routing_table = RoutingTable::try_from(btreemap! {
        CanisterIdRange {start: CANISTER_1, end: CANISTER_1} => SUBNET_A,
        CanisterIdRange {start: CANISTER_2, end: CANISTER_2} => SUBNET_B,
    })
    .unwrap();

    // Fixture with 2 canisters.
    let mut fixture = ReplicatedStateFixture::with_canisters(&CANISTERS);

    // Give the canisters non-default priorities.
    fixture
        .state
        .metadata
        .subnet_schedule
        .get_mut(CANISTER_1)
        .accumulated_priority = 1.into();
    fixture
        .state
        .metadata
        .subnet_schedule
        .get_mut(CANISTER_2)
        .accumulated_priority = 2.into();

    // Stream with a couple of requests. The details don't matter, should be
    // retained unmodified on subnet A' only.
    fixture.push_to_stream(vec![
        request_to(CANISTER_1).into(),
        request_to(CANISTER_2).into(),
    ]);

    // Makes an `IngressHistoryState` with one `Received` message addressed to each
    // of `canisters`.
    let make_ingress_history = |canisters: &[CanisterId]| {
        let mut ingress_history = IngressHistoryState::default();
        for (i, canister) in CANISTERS.iter().enumerate() {
            if canisters.contains(canister) {
                ingress_history.insert(
                    message_test_id(i as u64),
                    IngressStatus::Known {
                        receiver: canister.get(),
                        user_id: user_test_id(i as u64),
                        time: UNIX_EPOCH,
                        state: IngressState::Received,
                    },
                    UNIX_EPOCH,
                    NumBytes::from(u64::MAX),
                    |_| {},
                );
            }
        }
        ingress_history
    };
    // Ingress history: 2 `Received` messages, addressed to canisters 1 and 2.
    // Should be retained on both sides after phase 1, split after phase 2.
    fixture.state.metadata.ingress_history = make_ingress_history(&CANISTERS);

    // Subnet queues. Should be preserved on subnet A' only.
    assert!(
        fixture
            .push_input(
                RequestBuilder::default()
                    .sender(CANISTER_1)
                    .receiver(SUBNET_A.into())
                    .build()
                    .into(),
            )
            .unwrap()
    );

    // Each resulting subnet must classify its own principal as local.
    for sender in [CANISTER_1, CANISTER_2, SUBNET_A.into(), SUBNET_B.into()] {
        for receiver in CANISTERS {
            assert!(
                fixture
                    .push_input(
                        RequestBuilder::default()
                            .sender(sender)
                            .receiver(receiver)
                            .build()
                            .into(),
                    )
                    .unwrap()
            );
        }
    }
    for canister in CANISTERS {
        assert_eq!(3, fixture.local_subnet_input_schedule(&canister).len());
        assert_eq!(1, fixture.remote_subnet_input_schedule(&canister).len());
    }

    // Add some refunds. Should be retained on subnet A' only.
    fixture.state.add_refund(CANISTER_1, Cycles::new(100));
    fixture.state.add_refund(CANISTER_2, Cycles::new(200));

    //
    // Split off subnet A', phase 1.
    //
    let mut state_a = fixture
        .state
        .clone()
        .split(SUBNET_A, &routing_table, None)
        .unwrap();

    // Start off with the original state.
    let mut expected = fixture.state.clone();
    // Only `CANISTER_1` should be left; with the removal of `CANISTER_2` recorded as a
    // checkpoint operation, so that its directory is deleted from tip. (Its scheduling
    // priority is only pruned in phase 2, by `after_split()` below, so this cannot use
    // `remove_canister()`, which would drop it here.)
    expected.take_canister_state(&CANISTER_2);
    expected
        .metadata
        .unflushed_checkpoint_ops
        .push(UnflushedCheckpointOp::DeleteCanister(CANISTER_2));
    // And the split marker should be set.
    expected.metadata.split_from = Some(SUBNET_A);
    // Otherwise, the state should be the same.
    assert_eq!(expected, state_a);

    //
    // Subnet A', phase 2.
    //
    state_a.after_split();

    // `CANISTER_2` should have been removed from the schedule.
    expected.metadata.subnet_schedule.remove(&CANISTER_2);
    // Ingress history should only contain the message to `CANISTER_1`.
    expected.metadata.ingress_history = make_ingress_history(&[CANISTER_1]);
    // The input schedules of `CANISTER_1` should have been repartitioned.
    expected
        .canister_state_make_mut(&CANISTER_1)
        .unwrap()
        .system_state
        .split_input_schedules(&BTreeSet::from([CANISTER_1, SUBNET_A.into()]));

    // And the split marker should be reset.
    expected.metadata.split_from = None;
    // Everything else should be the same as in phase 1.
    assert_eq!(expected, state_a);

    //
    // Split off subnet B, phase 1.
    //
    let mut state_b = fixture
        .state
        .clone()
        .split(SUBNET_B, &routing_table, None)
        .unwrap();

    // Subnet B state is based off of an empty state.
    let mut expected = ReplicatedState::new(SUBNET_B, fixture.state.metadata.own_subnet_type);
    // Only `CANISTER_2` should be left, with no scheduling priority.
    expected.put_canister_state(fixture.state.canister_state(&CANISTER_2).unwrap().clone());
    expected.metadata.subnet_schedule.remove(&CANISTER_2);
    // The removal of `CANISTER_1` should have been recorded as a checkpoint operation,
    // so that its directory is deleted from tip.
    expected
        .metadata
        .unflushed_checkpoint_ops
        .push(UnflushedCheckpointOp::DeleteCanister(CANISTER_1));
    // The full ingress history should be preserved.
    expected.metadata.ingress_history = fixture.state.metadata.ingress_history.clone();
    // And the split marker should be set.
    expected.metadata.split_from = Some(SUBNET_A);
    // Otherwise, the state should be the same.
    assert_eq!(expected, state_b);

    //
    // Subnet B, phase 2.
    //

    // Loading `state_b` will populate the scheduling priority for `CANISTER_2`.
    state_b.canister_priority_mut(CANISTER_2);

    state_b.after_split();

    // Ingress history should only contain the message to `CANISTER_2`.
    expected.metadata.ingress_history = make_ingress_history(&[CANISTER_2]);
    // The input schedules of `CANISTER_2` should have been repartitioned.
    expected
        .canister_state_make_mut(&CANISTER_2)
        .unwrap()
        .system_state
        .split_input_schedules(&BTreeSet::from([CANISTER_2, SUBNET_B.into()]));

    // And the split marker should be reset.
    expected.metadata.split_from = None;
    // The canister priority for `CANISTER_2` is replaced with the default, as it
    // was not persisted.
    expected.metadata.subnet_schedule.get_mut(CANISTER_2);
    // Everything else should be the same as in phase 1.
    assert_eq!(expected, state_b);
}

#[test]
fn online_split() {
    // We will be splitting subnet A into A' and B.
    const SUBNET_A: SubnetId = SUBNET_ID;
    const SUBNET_B: SubnetId = SUBNET_1;

    const CANISTER_1: CanisterId = CanisterId::from_u64(1);
    const CANISTER_2_U64: u64 = 2;
    const CANISTER_2: CanisterId = CanisterId::from_u64(CANISTER_2_U64);
    const CANISTERS: [CanisterId; 2] = [CANISTER_1, CANISTER_2];

    // Fixture with 2 canisters.
    let mut fixture = ReplicatedStateFixture::with_canisters(&CANISTERS);

    // Retain `CANISTER_1` on `SUBNET_A`, migrate `CANISTER_2` to `SUBNET_B`.
    let routing_table = RoutingTable::try_from(btreemap! {
        CanisterIdRange {start: CanisterId::from_u64(0), end: CanisterId::from_u64(CANISTER_2_U64 - 1)} => SUBNET_A,
        CanisterIdRange {start: CanisterId::from_u64(CANISTER_2_U64), end: CanisterId::from_u64(CANISTER_2_U64)} => SUBNET_B,
        CanisterIdRange {start: CanisterId::from_u64(CANISTER_2_U64 + 1), end: CanisterId::from_u64(CANISTER_IDS_PER_SUBNET - 1)} => SUBNET_A,
    })
    .unwrap();
    fixture
        .state
        .metadata
        .modify_network_topology(|network_topology| {
            network_topology.set_routing_table(routing_table.clone());
        });

    // Stream with a couple of requests. The details don't matter, should be
    // retained unmodified on subnet A' only.
    fixture.push_to_stream(vec![
        request_to(CANISTER_1).into(),
        request_to(CANISTER_2).into(),
    ]);

    // Each resulting subnet must classify its own principal as local.
    for sender in [CANISTER_1, CANISTER_2, SUBNET_A.into(), SUBNET_B.into()] {
        for receiver in CANISTERS {
            assert!(
                fixture
                    .push_input(
                        RequestBuilder::default()
                            .sender(sender)
                            .receiver(receiver)
                            .build()
                            .into(),
                    )
                    .unwrap()
            );
        }
    }
    for canister in CANISTERS {
        assert_eq!(3, fixture.local_subnet_input_schedule(&canister).len());
        assert_eq!(1, fixture.remote_subnet_input_schedule(&canister).len());
    }

    // Subnet queues. Should be preserved on subnet A' only.
    assert!(
        fixture
            .push_input(
                RequestBuilder::default()
                    .sender(CANISTER_1)
                    .receiver(SUBNET_A.into())
                    .build()
                    .into(),
            )
            .unwrap()
    );

    // Add some refunds. Should be retained on subnet A' only.
    fixture.state.add_refund(CANISTER_1, Cycles::new(100));
    fixture.state.add_refund(CANISTER_2, Cycles::new(200));

    // Take snapshots of both canisters.
    let mut take_shapshot = |canister_id| {
        let canister = fixture.state.canister_state_make_mut(&canister_id).unwrap();
        let snapshot = CanisterSnapshot::from_canister(canister, UNIX_EPOCH).unwrap();
        let snapshot_id =
            SnapshotId::from((canister.canister_id(), canister.new_local_snapshot_id()));
        canister
            .canister_snapshots
            .push(snapshot_id, snapshot.into());
        snapshot_id
    };
    take_shapshot(CANISTER_1);
    take_shapshot(CANISTER_2);

    // Add aborted `install_code` tasks to both canisters, with the same prepayment.
    let prepaid_install_code_cycles = CompoundCycles::<Instructions>::new(
        Cycles::new(1_000_000),
        CanisterCyclesCostSchedule::Normal,
    );
    let mut add_aborted_install_code_task = |canister_id| {
        let canister = fixture.state.canister_state_make_mut(&canister_id).unwrap();
        let balance_before_prepayment = canister.system_state.balance();
        canister
            .system_state
            .consume_cycles(prepaid_install_code_cycles);
        // The prepayment was taken out of the balance.
        assert_eq!(
            canister.system_state.balance(),
            balance_before_prepayment - prepaid_install_code_cycles.real()
        );
        canister
            .system_state
            .task_queue
            .enqueue(ExecutionTask::AbortedInstallCode {
                message: CanisterCall::Request(RequestBuilder::default().build().into()),
                call_id: InstallCodeCallId::new(3_u64),
                prepaid_execution_cycles: prepaid_install_code_cycles,
            });
        // Canister must be in the subnet schedule.
        fixture.state.canister_priority_mut(canister_id);
        balance_before_prepayment
    };
    add_aborted_install_code_task(CANISTER_1);
    let canister_2_balance_before_prepayment = add_aborted_install_code_task(CANISTER_2);

    //
    // Split off subnet A'.
    //
    let state_a = fixture
        .state
        .clone()
        .online_split(SUBNET_A, SUBNET_B)
        .unwrap();

    // Start off with the original state (plus new routing table).
    let mut expected = fixture.state.clone();
    // Only `CANISTER_1` should be left; with the removal of `CANISTER_2` and of its
    // snapshot recorded as checkpoint operations, so that their directories are deleted
    // from tip.
    expected.remove_canister(&CANISTER_2);
    // The input schedules of `CANISTER_1` should have been repartitioned.
    expected
        .canister_state_make_mut(&CANISTER_1)
        .unwrap()
        .system_state
        .split_input_schedules(&BTreeSet::from([CANISTER_1, SUBNET_A.into()]));

    // And the split marker should be set.
    expected.metadata.subnet_split_from = Some(SUBNET_A);

    // Everything else should be unchanged.
    assert_eq!(expected, state_a);

    //
    // Split off subnet B.
    //
    let state_b = fixture
        .state
        .clone()
        .online_split(SUBNET_B, SUBNET_A)
        .unwrap();

    // Start off with the original state.
    let mut expected = fixture.state.clone();
    // New subnet ID.
    expected.metadata.own_subnet_id = SUBNET_B;
    // Only `CANISTER_2` should be hosted; with the removal of `CANISTER_1` and of its
    // snapshot recorded as checkpoint operations, so that their directories are deleted
    // from tip.
    expected.remove_canister(&CANISTER_1);
    // The input schedules of `CANISTER_2` should have been repartitioned.
    let canister_state = expected.canister_state_make_mut(&CANISTER_2).unwrap();
    canister_state
        .system_state
        .split_input_schedules(&BTreeSet::from([CANISTER_2, SUBNET_B.into()]));
    // The in-progress `install_code` task should have been dropped, with the cycles
    // prepaid for it refunded in full.
    canister_state.system_state.task_queue = Default::default();
    canister_state
        .system_state
        .refund_cycles(prepaid_install_code_cycles, prepaid_install_code_cycles);

    // Streams, subnet queues and refunds should be empty.
    expected.take_streams();
    expected.put_subnet_queues(Default::default());
    expected.take_refunds(|_| true);

    // And the split marker should be set.
    expected.metadata.subnet_split_from = Some(SUBNET_A);

    // Everything else should be unchanged.
    assert_eq!(expected, state_b);

    // And, explicitly: the prepayment was refunded in full, so `CANISTER_2` is back
    // to the balance it had before it was charged.
    assert_eq!(
        state_b
            .canister_state(&CANISTER_2)
            .unwrap()
            .system_state
            .balance(),
        canister_2_balance_before_prepayment
    );
}

#[test]
fn after_merge_repartitions_canister_and_subnet_input_schedules() {
    let subnet = CanisterId::from(SUBNET_ID);
    let remote = canister_test_id(3);
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_ID, OTHER_CANISTER_ID]);
    let imported = fixture
        .state
        .take_canister_state(&OTHER_CANISTER_ID)
        .unwrap();

    // A management canister response is already waiting in the caller's local queue.
    let callback = fixture
        .push_output_request(
            OutputRequestBuilder::default()
                .sender(CANISTER_ID)
                .receiver(subnet)
                .build(),
            UNIX_EPOCH,
        )
        .unwrap();
    fixture.pop_output().unwrap();
    let response = Response {
        originator_reply_callback: callback,
        ..response_from(subnet)
    };
    assert_eq!(Ok(true), fixture.push_input(response.into()));

    // Neither sender is hosted yet, so both management requests are enqueued in the
    // subnet's remote sender schedule.
    for sender in [OTHER_CANISTER_ID, remote] {
        let request = Request {
            sender,
            ..request_to(subnet)
        };
        assert_eq!(Ok(true), fixture.push_input(request.into()));
    }

    fixture.state.put_canister_state(imported);
    fixture.state.metadata.subnet_merged = true;
    fixture.state.after_merge(
        Height::new(1),
        UNIX_EPOCH,
        NumBytes::from(u64::MAX),
        |_, _| {},
    );

    assert_eq!(fixture.local_subnet_input_schedule(&CANISTER_ID), &[subnet]);
    assert!(
        fixture
            .remote_subnet_input_schedule(&CANISTER_ID)
            .is_empty()
    );
    let queues = fixture.state.subnet_queues();
    assert_eq!(queues.local_sender_schedule(), &[OTHER_CANISTER_ID]);
    assert_eq!(queues.remote_sender_schedule(), &[remote]);
}

#[test]
fn after_merge_repartitions_sender_of_expired_input() {
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_ID, OTHER_CANISTER_ID]);
    let imported = fixture
        .state
        .take_canister_state(&OTHER_CANISTER_ID)
        .unwrap();
    assert_eq!(
        Ok(true),
        fixture.push_input(best_effort_request_from(OTHER_CANISTER_ID).into())
    );
    fixture.state.metadata.batch_time = Time::from_nanos_since_unix_epoch(u64::MAX);
    assert_eq!(1, fixture.time_out_messages());
    assert!(
        !fixture
            .state
            .canister_state(&CANISTER_ID)
            .unwrap()
            .has_input()
    );
    assert_eq!(
        fixture.remote_subnet_input_schedule(&CANISTER_ID),
        &[OTHER_CANISTER_ID]
    );

    fixture.state.put_canister_state(imported);
    fixture.state.metadata.subnet_merged = true;
    fixture.state.after_merge(
        Height::new(1),
        fixture.state.time(),
        NumBytes::from(u64::MAX),
        |_, _| {},
    );

    // Without repartitioning, a later message from this sender would be served from
    // the stale remote schedule entry.
    assert_eq!(
        fixture.local_subnet_input_schedule(&CANISTER_ID),
        &[OTHER_CANISTER_ID]
    );
    assert!(
        fixture
            .remote_subnet_input_schedule(&CANISTER_ID)
            .is_empty()
    );
}

#[test]
fn after_merge() {
    const CANISTER_1: CanisterId = CanisterId::from_u64(1);
    const CANISTER_2: CanisterId = CanisterId::from_u64(2);
    const CANISTER_3: CanisterId = CanisterId::from_u64(3);
    const CANISTER_4: CanisterId = CanisterId::from_u64(4);

    // A time different from the state time (`UNIX_EPOCH`), so that pre-existing
    // ingress history entries can be told apart from newly recorded ones.
    let before = Time::from_nanos_since_unix_epoch(13);
    // The time of the batch being processed. Different from both the state time
    // and `before`, to ensure that newly recorded entries are timestamped with the
    // batch time (as opposed to the time of the state resulting from the merge).
    let batch_time = Time::from_nanos_since_unix_epoch(42);

    // Makes a not yet responded call context with the given origin.
    fn open_call_context(call_origin: CallOrigin) -> CallContext {
        CallContext::new(
            call_origin,
            false, // responded
            false, // deleted
            Cycles::zero(),
            UNIX_EPOCH,
            RequestMetadata::for_new_call_tree(UNIX_EPOCH),
            None,
        )
    }

    // Makes an ingress call origin for the given message.
    fn ingress_origin(message: u64) -> CallOrigin {
        CallOrigin::Ingress(
            user_test_id(message),
            message_test_id(message),
            "update".into(),
        )
    }

    // Makes an aborted execution of the given input. `after_merge()` does not look
    // at the prepaid execution cycles, so any amount will do.
    fn aborted_execution(input: CanisterMessage) -> ExecutionTask {
        ExecutionTask::AbortedExecution {
            input: CanisterMessageOrTask::Message(input),
            prepaid_execution_cycles: CompoundCycles::new(
                Cycles::zero(),
                CanisterCyclesCostSchedule::Normal,
            ),
        }
    }

    // Makes an ingress status with the given receiver, message and state.
    let ingress_status = |receiver: CanisterId, message: u64, time, state| IngressStatus::Known {
        receiver: receiver.get(),
        user_id: user_test_id(message),
        time,
        state,
    };

    // Start off with `CANISTER_1` only, as `CANISTER_2` was hosted by another subnet
    // before the merge.
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_1]);

    // An input from `CANISTER_2` to `CANISTER_1`, enqueued while `CANISTER_2` was
    // still remote, so it landed in `CANISTER_1`'s remote sender schedule.
    assert!(
        fixture
            .push_input(
                RequestBuilder::default()
                    .sender(CANISTER_2)
                    .receiver(CANISTER_1)
                    .build()
                    .into(),
            )
            .unwrap()
    );
    assert!(fixture.local_subnet_input_schedule(&CANISTER_1).is_empty());
    assert_eq!(
        &VecDeque::from(vec![CANISTER_2]),
        fixture.remote_subnet_input_schedule(&CANISTER_1)
    );

    // `CANISTER_2` is now hosted by the merged subnet.
    let canister_2_fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_2]);
    let canister_2_state = canister_2_fixture
        .state
        .canister_state(&CANISTER_2)
        .unwrap()
        .clone();
    fixture.state.put_canister_state(canister_2_state);

    // An in-progress ingress message to `CANISTER_1`, with no ingress history entry.
    let canister_1 = fixture.state.canister_state_make_mut(&CANISTER_1).unwrap();
    canister_1
        .system_state
        .with_call_context(open_call_context(ingress_origin(1)));
    // An ingress message that was already responded to; and an in-progress canister
    // update call. Neither should be recorded in the ingress history.
    canister_1.system_state.with_call_context(CallContext::new(
        ingress_origin(2),
        true,  // responded
        false, // deleted
        Cycles::zero(),
        UNIX_EPOCH,
        RequestMetadata::for_new_call_tree(UNIX_EPOCH),
        None,
    ));
    canister_1
        .system_state
        .with_call_context(open_call_context(CallOrigin::CanisterUpdate(
            CANISTER_2,
            CallbackId::from(3),
            NO_DEADLINE,
            "update".into(),
        )));

    // Three in-progress ingress messages to `CANISTER_2`: one with no ingress
    // history entry; one already recorded as `Processing`; and one recorded with an
    // unexpected status.
    let canister_2 = fixture.state.canister_state_make_mut(&CANISTER_2).unwrap();
    for message in [4, 5, 6] {
        canister_2
            .system_state
            .with_call_context(open_call_context(ingress_origin(message)));
    }
    // An ingress message to `CANISTER_2` whose execution was aborted, with no
    // ingress history entry. It has no call context, as that is only created once
    // its execution completes.
    canister_2
        .system_state
        .task_queue
        .enqueue(aborted_execution(CanisterMessage::Ingress(Arc::new(
            IngressBuilder::new()
                .source(user_test_id(7))
                .receiver(CANISTER_2)
                .message_id(message_test_id(7))
                .build(),
        ))));
    // An aborted execution of a canister request to `CANISTER_1`. It should not be
    // recorded in the ingress history.
    fixture
        .state
        .canister_state_make_mut(&CANISTER_1)
        .unwrap()
        .system_state
        .task_queue
        .enqueue(aborted_execution(CanisterMessage::Request(Arc::new(
            RequestBuilder::default()
                .sender(CANISTER_2)
                .receiver(CANISTER_1)
                .build(),
        ))));

    let processing_5 = ingress_status(CANISTER_2, 5, before, IngressState::Processing);
    let received_6 = ingress_status(CANISTER_2, 6, before, IngressState::Received);
    for (message, status) in [(5, processing_5.clone()), (6, received_6.clone())] {
        fixture.state.metadata.ingress_history.insert(
            message_test_id(message),
            status,
            before,
            NumBytes::from(u64::MAX),
            |_| {},
        );
    }

    // Two more canisters that were hosted by the other subnet before the merge:
    // `CANISTER_3` has a heap delta debit; `CANISTER_4` has a task, but nothing that
    // requires it to be in the subnet schedule.
    for canister_id in [CANISTER_3, CANISTER_4] {
        let canister_state = ReplicatedStateFixture::with_canisters(&[canister_id])
            .state
            .canister_state(&canister_id)
            .unwrap()
            .clone();
        fixture.state.put_canister_state(canister_state);
    }
    fixture
        .state
        .canister_state_make_mut(&CANISTER_3)
        .unwrap()
        .scheduler_state
        .heap_delta_debit = NumBytes::from(1);
    fixture
        .state
        .canister_state_make_mut(&CANISTER_4)
        .unwrap()
        .system_state
        .task_queue
        .enqueue(ExecutionTask::Heartbeat);

    let mut state = fixture.state;
    state.metadata.subnet_merged = true;

    // The subnet schedule only covers `CANISTER_1`, with a long execution start
    // round. The other canisters were hosted by the other subnet, so they have no
    // scheduling priority.
    let original_start_round = ExecutionRound::new(7);
    let merge_height = Height::new(20);
    state
        .canister_priority_mut(CANISTER_1)
        .long_execution_start_round = Some(original_start_round);
    let scheduled_canisters = |state: &ReplicatedState| {
        state
            .canister_priorities()
            .iter()
            .map(|(canister_id, _)| *canister_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(vec![CANISTER_1], scheduled_canisters(&state));

    let unexpected_statuses = RefCell::new(Vec::new());
    state.after_merge(
        merge_height,
        batch_time,
        NumBytes::from(u64::MAX),
        |message_id, status| {
            unexpected_statuses
                .borrow_mut()
                .push((message_id.clone(), status.clone()));
        },
    );

    // `CANISTER_2` (long execution) and `CANISTER_3` (heap delta debit) were added
    // to the subnet schedule; `CANISTER_4` was not.
    assert_eq!(
        vec![CANISTER_1, CANISTER_2, CANISTER_3],
        scheduled_canisters(&state)
    );
    // The long execution start round of `CANISTER_1` was preserved; that of
    // `CANISTER_2` was initialized; and `CANISTER_3` has none.
    assert_eq!(
        state
            .canister_priority(&CANISTER_1)
            .long_execution_start_round,
        Some(original_start_round)
    );
    assert_eq!(
        state.canister_priority(&CANISTER_2),
        &CanisterPriority {
            long_execution_start_round: Some(ExecutionRound::new(merge_height.get())),
            ..CanisterPriority::DEFAULT
        }
    );
    assert_eq!(
        state.canister_priority(&CANISTER_3),
        &CanisterPriority::DEFAULT
    );

    // The merge marker was reset.
    assert!(!state.metadata.subnet_merged);

    // And `CANISTER_2` was moved from `CANISTER_1`'s remote to its local sender
    // schedule, now that both canisters are hosted by the same subnet.
    let queues = state
        .canister_state(&CANISTER_1)
        .unwrap()
        .system_state
        .queues();
    assert_eq!(
        &VecDeque::from(vec![CANISTER_2]),
        queues.local_sender_schedule()
    );
    assert!(queues.remote_sender_schedule().is_empty());

    // Only the `Received` entry of message 6 was reported as unexpected.
    assert_eq!(
        vec![(message_test_id(6), received_6.clone())],
        unexpected_statuses.into_inner()
    );

    // Messages 1, 4 and 7 were recorded as `Processing` at the batch time; the existing
    // entries of messages 5 and 6 were left alone; and nothing else was recorded.
    let expected = BTreeMap::from([
        (
            message_test_id(1),
            ingress_status(CANISTER_1, 1, batch_time, IngressState::Processing),
        ),
        (
            message_test_id(4),
            ingress_status(CANISTER_2, 4, batch_time, IngressState::Processing),
        ),
        (message_test_id(5), processing_5),
        (message_test_id(6), received_6),
        (
            message_test_id(7),
            ingress_status(CANISTER_2, 7, batch_time, IngressState::Processing),
        ),
    ]);
    assert_eq!(
        expected,
        state
            .metadata
            .ingress_history
            .statuses()
            .map(|(message_id, status)| (message_id.clone(), status.clone()))
            .collect::<BTreeMap<_, _>>()
    );
}

#[test]
#[should_panic(expected = "Not a state resulting from a subnet merge")]
fn after_merge_without_merge_marker() {
    ReplicatedStateFixture::new().state.after_merge(
        Height::new(1),
        UNIX_EPOCH,
        NumBytes::from(u64::MAX),
        |_, _| {},
    );
}

#[test]
fn input_source_roundtrip() {
    use ic_protobuf::state::queues::v1::canister_queues as pb;

    for initial in InputSource::iter() {
        let encoded = pb::NextInputQueue::from(&initial);
        let round_trip = InputSource::from(encoded);

        assert_eq!(initial, round_trip);
    }
}

#[test]
fn compatibility_for_input_source() {
    // If this fails, you are making a potentially incompatible change to `NextInputQueue`.
    // See note [Handling changes to Enums in Replicated State] for how to proceed.
    assert_eq!(
        InputSource::iter().map(|x| x as i32).collect::<Vec<i32>>(),
        [0, 1, 2]
    );
}

#[test]
fn ready_for_migration() {
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_ID, OTHER_CANISTER_ID]);

    // Canister is running, not ready for migration.
    assert!(!fixture.state.ready_for_migration(&CANISTER_ID));

    fixture
        .push_input(best_effort_request_from(OTHER_CANISTER_ID).into())
        .unwrap();
    fixture.stop_canister();

    // Input queue is not empty, not ready for migration.
    assert!(!fixture.state.ready_for_migration(&CANISTER_ID));

    fixture.pop_input().unwrap();
    fixture.push_output_response(best_effort_response_to(OTHER_CANISTER_ID));

    // Output queue is not empty, not ready for migration.
    assert!(!fixture.state.ready_for_migration(&CANISTER_ID));

    // Empty output queue.
    let response = fixture.pop_output().unwrap();
    assert!(fixture.state.ready_for_migration(&CANISTER_ID));

    // Put best-effort response into the stream, still ready for migration.
    fixture.push_to_stream(vec![response]);
    assert!(fixture.state.ready_for_migration(&CANISTER_ID));

    // Put a guaranteed response from a different canister into the stream, still ready for migration.
    fixture.push_to_stream(vec![response_from(OTHER_CANISTER_ID).into()]);
    assert!(fixture.state.ready_for_migration(&CANISTER_ID));

    // Put a guaranteed response from the canister into the stream, not ready for migration.
    fixture.push_to_stream(vec![response_to(OTHER_CANISTER_ID).into()]);
    assert!(!fixture.state.ready_for_migration(&CANISTER_ID));

    // Remove some messages from the stream, but not the guaranteed response, still not ready for migration.
    fixture.discard_from_stream(2);
    assert!(!fixture.state.ready_for_migration(&CANISTER_ID));

    // Remove the guaranteed response from the stream, ready for migration.
    fixture.discard_from_stream(1);
    assert!(fixture.state.ready_for_migration(&CANISTER_ID));
}

#[test]
fn credit_refund() {
    let mut fixture = ReplicatedStateFixture::with_canisters(&[CANISTER_ID]);
    let initial_balance = fixture.canister_balance(&CANISTER_ID).unwrap();

    // Refund 10 cycles to `CANISTER_ID`.
    let credited = fixture
        .state
        .credit_refund(&Refund::anonymous(CANISTER_ID, Cycles::new(10)));
    assert!(credited);
    assert_eq!(
        Some(initial_balance + Cycles::new(10)),
        fixture.canister_balance(&CANISTER_ID)
    );

    // Refunding to a non-existent canister is a no-op.
    let credited = fixture
        .state
        .credit_refund(&Refund::anonymous(OTHER_CANISTER_ID, Cycles::new(11)));
    assert!(!credited);
    assert_eq!(
        Some(initial_balance + Cycles::new(10)),
        fixture.canister_balance(&CANISTER_ID)
    );
    assert_eq!(None, fixture.canister_balance(&OTHER_CANISTER_ID));
}

/// A replica restarting from a checkpoint must arrive at the same
/// `consumed_cycles_total_including_canisters_monotonic` as one that keeps running:
/// `ReplicatedState::new_from_checkpoint` re-derives the aggregate from the
/// persisted subnet-level total and the loaded canisters, exactly as
/// `refresh_consumed_cycles` does on every commit. Were the two to diverge, the
/// certified `/subnet/<subnet_id>/metrics` subtree -- and hence the state hash
/// -- would differ across a restart.
#[test]
fn consumed_cycles_total_is_the_same_across_a_restart() {
    // Non-zero subnet-level consumption, covering both ways it accumulates:
    // deleted canisters and subnet-level use cases.
    let mut metadata = SystemMetadata::new(SUBNET_ID, SubnetType::Application);
    let subnet_metrics = &mut metadata.subnet_metrics;
    subnet_metrics.observe_consumed_cycles_by_deleted_canisters(NominalCycles::new(1_000));
    subnet_metrics.observe_consumed_cycles_with_use_case(
        CyclesUseCase::HTTPOutcalls,
        NominalCycles::new(200),
    );
    subnet_metrics.observe_consumed_cycles_with_use_case(
        CyclesUseCase::ECDSAOutcalls,
        NominalCycles::new(30),
    );
    subnet_metrics.observe_consumed_cycles_with_use_case(
        CyclesUseCase::SchnorrOutcalls,
        NominalCycles::new(4),
    );
    let subnet_level = metadata.subnet_metrics.consumed_cycles_total();
    assert!(subnet_level > NominalCycles::zero());

    // A still-existing canister that has consumed some cycles via a direct charge,
    // and has prepaid some more whose refund is still outstanding (and thus does
    // not count as consumed yet).
    let mut canister = CanisterState::new(
        SystemState::new_running_for_testing(
            CANISTER_ID,
            user_test_id(24).get(),
            Cycles::new(1 << 36),
            NumSeconds::from(100_000),
        ),
        None,
        SchedulerState::default(),
        CanisterSnapshots::default(),
    );
    let memory_charge =
        CompoundCycles::<Memory>::new(Cycles::new(7_890), CanisterCyclesCostSchedule::Normal);
    canister.system_state.consume_cycles(memory_charge);
    canister
        .system_state
        .consume_cycles(CompoundCycles::<Instructions>::new(
            Cycles::new(123_456),
            CanisterCyclesCostSchedule::Normal,
        ));
    let consumed_by_canister_monotonic = canister
        .system_state
        .canister_metrics()
        .consumed_cycles_monotonic();
    assert_eq!(consumed_by_canister_monotonic, memory_charge.nominal());

    // A running replica publishes the aggregate on every commit.
    let mut live = ReplicatedState::new(SUBNET_ID, SubnetType::Application);
    live.metadata.subnet_metrics = metadata.subnet_metrics.clone();
    live.put_canister_state(canister.clone());
    live.refresh_consumed_cycles();
    assert_eq!(
        live.metadata
            .subnet_metrics
            .consumed_cycles_total_including_canisters_monotonic(),
        subnet_level + consumed_by_canister_monotonic
    );

    // A replica restarting from a checkpoint holding the same canister and the
    // same persisted subnet metrics derives the aggregate on load.
    let restarted = ReplicatedState::new_from_checkpoint(
        btreemap! { CANISTER_ID => Arc::new(canister) },
        metadata,
        CanisterQueues::default(),
        RefundPool::default(),
        RawQueryStats::default(),
    );

    // Not just the aggregate: every field the certified metrics leaf encodes.
    assert_eq!(
        live.metadata.subnet_metrics,
        restarted.metadata.subnet_metrics
    );
}

#[test_strategy::proptest]
fn peek_and_next_consistent(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, Some(5)))]
    state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
) {
    let (mut replicated_state, _, total_requests) = state_and_queues;

    let mut output_iter = replicated_state.output_into_iter();

    let mut num_requests = 0;
    while let Some(msg) = output_iter.peek() {
        num_requests += 1;
        prop_assert_eq!(Some(msg.clone()), output_iter.next());
    }

    drop(output_iter);
    prop_assert_eq!(total_requests, num_requests);
    prop_assert_eq!(replicated_state.output_message_count(), 0);
}

/// Replicated state with multiple canisters, each with multiple output queues
/// of size 1. Some messages are consumed, some (size 1) queues are excluded.
///
/// Expect consumed + excluded to equal initial size. Expect the messages in
/// excluded queues to be left in the state.
#[test_strategy::proptest]
fn peek_and_next_consistent_with_exclude_queue(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, None))] state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
    #[strategy(0..=1)] start: i32,
    #[strategy(2..=5)] exclude_step: i32,
) {
    let (mut replicated_state, _, total_requests) = state_and_queues;

    let mut output_iter = replicated_state.output_into_iter();

    let mut i = start;
    let mut excluded = 0;
    let mut consumed = 0;
    while let Some(msg) = output_iter.peek() {
        i += 1;
        if i % exclude_step == 0 {
            output_iter.exclude_queue();
            excluded += 1;
        } else {
            prop_assert_eq!(Some(msg.clone()), output_iter.next());
            consumed += 1;
        }
    }

    drop(output_iter);
    prop_assert_eq!(total_requests, excluded + consumed);
    prop_assert_eq!(replicated_state.output_message_count(), excluded);
}

#[test_strategy::proptest]
fn iter_yields_correct_elements(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, None))] state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
) {
    let (mut replicated_state, mut raw_requests, _total_requests) = state_and_queues;

    let mut output_iter = replicated_state.output_into_iter();

    for msg in &mut output_iter {
        let mut requests = raw_requests.pop_front().unwrap();
        while requests.is_empty() {
            requests = raw_requests.pop_front().unwrap();
        }

        if let Some(raw_msg) = requests.pop_front() {
            prop_assert_eq!(
                &msg,
                &raw_msg,
                "Popped message does not correspond with expected message. popped: {:?}. expected: {:?}.",
                msg,
                raw_msg
            );
        } else {
            prop_assert!(
                false,
                "Pop yielded an element that was not contained in the respective queue"
            );
        }

        raw_requests.push_back(requests);
    }

    drop(output_iter);
    // Ensure that actually all elements have been consumed.
    prop_assert_eq!(
        raw_requests
            .iter()
            .map(|requests| requests.len())
            .sum::<usize>(),
        0
    );
    prop_assert_eq!(replicated_state.output_message_count(), 0);
}

#[test_strategy::proptest]
fn iter_with_exclude_queue_yields_correct_elements(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, None))] state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
    #[strategy(0..=1)] start: i32,
    #[strategy(2..=5)] ignore_step: i32,
) {
    let (mut replicated_state, mut raw_requests, total_requests) = state_and_queues;

    let mut consumed = 0;
    let mut ignored_requests = Vec::new();
    // Check whether popping elements with ignores in between yields the expected messages
    {
        let mut output_iter = replicated_state.output_into_iter();

        let mut i = start;
        while let Some(msg) = output_iter.peek() {
            let mut requests = raw_requests.pop_front().unwrap();
            while requests.is_empty() {
                requests = raw_requests.pop_front().unwrap();
            }

            i += 1;
            if i % ignore_step == 0 {
                // Popping the front of the requests will amount to the same as ignoring as
                // we use queues of size one in this test.
                let popped = requests.pop_front().unwrap();
                prop_assert_eq!(msg, &popped);
                output_iter.exclude_queue();
                ignored_requests.push(popped);
                // We push the queue to the front as the canister gets another chance if one
                // of its queues are ignored in the current implementation.
                raw_requests.push_front(requests);
                continue;
            }

            let msg = output_iter.next().unwrap();
            if let Some(raw_msg) = requests.pop_front() {
                consumed += 1;
                prop_assert_eq!(
                    &msg,
                    &raw_msg,
                    "Popped message does not correspond with expected message. popped: {:?}. expected: {:?}.",
                    msg,
                    raw_msg
                );
            } else {
                prop_assert!(
                    false,
                    "Pop yielded an element that was not contained in the respective queue"
                );
            }

            raw_requests.push_back(requests);
        }
    }

    let remaining_output = replicated_state.output_message_count();

    prop_assert_eq!(remaining_output, total_requests - consumed);
    prop_assert_eq!(remaining_output, ignored_requests.len());

    for raw in ignored_requests {
        let queues = if let Some(canister) = replicated_state.canister_state_make_mut(&raw.sender())
        {
            canister.system_state.queues_mut()
        } else {
            replicated_state.subnet_queues_mut()
        };

        let msg = queues.pop_canister_output(&raw.receiver()).unwrap();
        prop_assert_eq!(raw, msg);
    }

    prop_assert_eq!(replicated_state.output_message_count(), 0);
}

#[test_strategy::proptest]
fn ignore_leaves_state_untouched(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, Some(5)))]
    state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
) {
    let (mut replicated_state, _, _) = state_and_queues;

    let expected_state = replicated_state.clone();
    {
        let mut output_iter = replicated_state.output_into_iter();

        while output_iter.peek().is_some() {
            output_iter.exclude_queue();
        }
    }

    prop_assert_eq!(expected_state, replicated_state);
}

#[test_strategy::proptest]
fn peek_next_loop_with_exclude_queue_terminates(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, Some(5)))]
    state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
    #[strategy(0..=1)] start: i32,
    #[strategy(2..=5)] ignore_step: i32,
) {
    let (mut replicated_state, _, _) = state_and_queues;

    let mut output_iter = replicated_state.output_into_iter();

    let mut i = start;
    while output_iter.peek().is_some() {
        i += 1;
        if i % ignore_step == 0 {
            output_iter.exclude_queue();
            continue;
        }
        output_iter.next();
    }
}

#[test_strategy::proptest]
fn iter_with_stale_entries_terminates(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, Some(5)))]
    state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
    #[strategy(any::<u32>())] batch_time_seconds: u32,
) {
    let (mut replicated_state, _, total_requests) = state_and_queues;

    const NANOS_PER_SEC: u64 = 1_000_000_000;
    replicated_state.metadata.batch_time =
        Time::from_nanos_since_unix_epoch(batch_time_seconds as u64 * NANOS_PER_SEC);
    let timed_out_messages = time_out_messages(&mut replicated_state);

    // Just consume all output messages.
    //
    // We cannot check the exact ordering because timing out some messages messes it
    // up, both across canisters and across a cainster's output queues.
    let output_messages = replicated_state.output_into_iter().count();

    // All messages have either been timed out or output.
    prop_assert_eq!(total_requests, timed_out_messages + output_messages);
    prop_assert_eq!(replicated_state.output_message_count(), 0);
}

#[test_strategy::proptest]
fn peek_next_loop_with_stale_entries_terminates(
    #[strategy(arb_replicated_state_with_output_queues(SUBNET_ID, 10, 10, Some(5)))]
    state_and_queues: (
        ReplicatedState,
        VecDeque<VecDeque<RequestOrResponse>>,
        usize,
    ),
    #[strategy(any::<u32>())] batch_time_seconds: u32,
) {
    let (mut replicated_state, _, total_requests) = state_and_queues;

    const NANOS_PER_SEC: u64 = 1_000_000_000;
    replicated_state.metadata.batch_time =
        Time::from_nanos_since_unix_epoch(batch_time_seconds as u64 * NANOS_PER_SEC);
    let timed_out_messages = time_out_messages(&mut replicated_state);

    let mut output_iter = replicated_state.output_into_iter();

    let mut output_messages = 0;
    while let Some(msg) = output_iter.peek() {
        output_messages += 1;
        prop_assert_eq!(Some(msg.clone()), output_iter.next());
    }
    drop(output_iter);

    // All messages have either been timed out or output.
    prop_assert_eq!(total_requests, timed_out_messages + output_messages);
    prop_assert_eq!(replicated_state.output_message_count(), 0);
}

/// Has `CANISTER_ID`, which the routing table assigns to `host_subnet`, call the
/// management canister of `SUBNET_ID`, and the management canister reply with a
/// payload of `payload_size` bytes. Returns whether
/// `induct_subnet_responses_to_local_canisters()` inducts the response.
fn inducts_management_response(payload_size: usize, host_subnet: SubnetId) -> bool {
    let subnet = CanisterId::from(SUBNET_ID);
    let mut fixture = ReplicatedStateFixture::new();
    let routing_table = RoutingTable::try_from(btreemap! {
        CanisterIdRange { start: CANISTER_ID, end: CANISTER_ID } => host_subnet,
    })
    .unwrap();
    fixture
        .state
        .metadata
        .modify_network_topology(|network_topology| {
            network_topology.set_routing_table(routing_table);
        });
    // `CANISTER_ID` calls the management canister, which receives the request...
    let request = OutputRequestBuilder::default()
        .sender(CANISTER_ID)
        .receiver(subnet)
        .build();
    fixture.push_output_request(request, UNIX_EPOCH).unwrap();
    let request = fixture.pop_output().unwrap();
    fixture.push_input(request).unwrap();
    let Some(SubnetMessage::Request(request)) = fixture.state.pop_subnet_input() else {
        panic!("Expected a request in the subnet input queues");
    };
    // ...and replies.
    fixture
        .state
        .push_subnet_output_response(Arc::new(Response {
            originator: CANISTER_ID,
            respondent: subnet,
            originator_reply_callback: request.sender_reply_callback,
            refund: Cycles::zero(),
            response_payload: Payload::Data(vec![0; payload_size]),
            deadline: request.deadline,
        }));

    let inducted = fixture.state.induct_subnet_responses_to_local_canisters();
    assert_eq!(inducted, !fixture.state.subnet_queues().has_output());
    inducted
}

/// `induct_subnet_responses_to_local_canisters()` moves a response from the subnet
/// output queues into the caller's input queue, but leaves a response above the
/// payload size limit to message routing.
#[test]
fn induct_subnet_responses_to_local_canisters_leaves_oversized_responses() {
    assert!(inducts_management_response(1_000, SUBNET_ID));
    assert!(!inducts_management_response(
        MAX_INTER_CANISTER_PAYLOAD_IN_BYTES.get() as usize + 1,
        SUBNET_ID
    ));
}

/// `induct_subnet_responses_to_local_canisters()` leaves a response to a canister
/// that the routing table assigns to another subnet to message routing, even if a
/// copy of the canister is still here.
#[test]
fn induct_subnet_responses_to_local_canisters_leaves_responses_to_canisters_hosted_elsewhere() {
    let other_subnet = SubnetId::new(PrincipalId::new(29, [0xfd; 29]));
    assert!(!inducts_management_response(1_000, other_subnet));
}
