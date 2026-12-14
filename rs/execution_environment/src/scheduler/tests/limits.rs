//! Tests for instruction, memory, callback, heap delta and other limits.

use super::super::test_utilities::{
    SchedulerTestBuilder, TestInstallCode, ingress, instructions, on_response, other_side,
};
use super::super::*;
use super::zero_instruction_overhead_config;
use crate::scheduler::test_utilities::EMPTY_WASM;
use ic_config::subnet_config::SchedulerConfig;
use ic_replicated_state::testing::CanisterQueuesTesting;
use ic_replicated_state::{NumWasmPages, num_bytes_try_from};
use proptest::prelude::*;

#[test]
fn round_instructions_limit_depends_on_slice_instructions() {
    // The instruction budget for canister execution is:
    //   budget = max_instructions_per_round
    //          - max(max_instructions_per_slice, max_instructions_per_install_code_slice)
    //          + 1
    //
    // This ensures that the total instructions consumed never exceed
    // `max_instructions_per_round` even if a new execution starts just before
    // the budget hits zero and then uses a full slice.
    //
    // Verify that a larger max instructions per slice or install code slice reduces
    // the effective budget and therefore the number of messages executed.
    fn execute_round(slice: u64, install_code_slice: u64) -> usize {
        let config = SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: NumInstructions::from(1000),
            max_instructions_per_message: NumInstructions::from(1000),
            max_instructions_per_slice: NumInstructions::from(slice),
            max_instructions_per_install_code_slice: NumInstructions::from(install_code_slice),
            ..zero_instruction_overhead_config()
        };

        let mut test = SchedulerTestBuilder::new()
            .with_scheduler_config(config)
            .build();
        let canister = test.create_canister();
        for _ in 0..15 {
            test.send_ingress(canister, ingress(100));
        }
        test.execute_round(ExecutionRoundType::OrdinaryRound);

        // Return the number of messages executed.
        15 - test.ingress_queue_size(canister)
    }

    // --- Scenario A: install_code_slice == slice (100) ---
    // budget = 1000 - max(100, 100) + 1 = 901
    // With 100-instruction messages the thread can execute:
    //   9 messages (budget 901 → 1), then the 10th starts (budget 1 > 0)
    //   and overshoots to -99. Total = 10 messages.
    assert_eq!(execute_round(100, 100), 10);

    // --- Scenario B: slice raised to 500 ---
    // budget = 1000 - max(500, 100) + 1 = 501
    // 5 messages (budget 501 → 1), 6th overshoots to -99. Total = 6 messages.
    assert_eq!(execute_round(500, 100), 6);

    // --- Scenario C: install_code_slice raised to 500 ---
    // budget = 1000 - max(100, 500) + 1 = 501
    // 5 messages (budget 501 → 1), 6th overshoots to -99. Total = 6 messages.
    assert_eq!(execute_round(100, 500), 6);
}

/// This test ensures that inner_loop() breaks out of the loop when the loop
/// consumes max_instructions_per_round.
#[test]
fn inner_loop_stops_when_max_instructions_per_round_consumed() {
    // Create a canister with 3 input messages. 2 of them consume all of
    // max_instructions_per_round. The 2 messages are executed in the first
    // iteration of the loop and then the loop breaks.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: NumInstructions::new(100),
            max_instructions_per_message: NumInstructions::new(50),
            max_instructions_per_slice: NumInstructions::new(50),
            max_instructions_per_install_code_slice: NumInstructions::new(50),
            ..zero_instruction_overhead_config()
        })
        .build();

    let canister_id = test.create_canister();
    test.send_ingress(canister_id, ingress(50));
    test.send_ingress(canister_id, ingress(50));
    test.send_ingress(canister_id, ingress(50));
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    assert_eq!(test.ingress_queue_size(canister_id), 1);
    let metrics = &test.scheduler().metrics;
    assert_eq!(metrics.execute_round_called.get(), 1);
    assert_eq!(metrics.inner_round_loop_consumed_max_instructions.get(), 1);
    assert_eq!(metrics.inner_loop_processed_non_zero_inputs_count.get(), 1);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        2
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

/// Verifies that the [`SchedulerConfig::instruction_overhead_per_execution`] puts
/// a limit on the number of update messages that will be executed in a single
/// round.
#[test]
fn test_message_limit_from_message_overhead() {
    // Create two canisters on the same subnet. When each one receives a
    // message, it sends a message to the other so that they ping-pong forever.
    let scheduler_config = SchedulerConfig {
        scheduler_cores: 2,
        max_instructions_per_message: NumInstructions::from(5_000_000_000),
        max_instructions_per_slice: NumInstructions::from(5_000_000_000),
        max_instructions_per_install_code_slice: NumInstructions::from(5_000_000_000),
        max_instructions_per_round: NumInstructions::from(7_000_000_000),
        instruction_overhead_per_execution: NumInstructions::from(1_999_999),
        instruction_overhead_per_canister: NumInstructions::from(0),
        instruction_overhead_per_canister_for_finalization: NumInstructions::from(0),
        ..SchedulerConfig::application_subnet()
    };
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(scheduler_config.clone())
        .build();

    let canister0 = test.create_canister();
    let canister1 = test.create_canister();

    // There are 7B instructions allowed per round, but we won't execute a
    // message unless we know there are 5B instructions left since that is the
    // maximum a message could use.  So execution will stop when we've used 2B
    // messages.  There is an overhead of 2M instructions per message so this
    // allows us to execute 1000 messages.  We stop when we've gone over the
    // limit, so one additional message will be handled.
    let expected_number_of_messages = (scheduler_config.max_instructions_per_round
        - scheduler_config.max_instructions_per_message)
        / scheduler_config.instruction_overhead_per_execution
        + 1;

    let mut callee = canister0;
    let mut call = other_side(callee, 1);

    for _ in 0..expected_number_of_messages * 3 {
        callee = if callee == canister1 {
            canister0
        } else {
            canister1
        };
        call = other_side(callee, 1).call(call, on_response(1));
    }

    let message = ingress(1).call(call, on_response(1));
    test.send_ingress(canister0, message);

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    // The expected number of messages were executed.
    assert_eq!(
        test.scheduler()
            .metrics
            .msg_execution_duration
            .get_sample_count(),
        expected_number_of_messages
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        expected_number_of_messages
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 2);
}

/// Tests that given specific subnet callback soft cap and guaranteed canister
/// callback quota values, two canisters trying to call themselves recursively
/// twice will result in the execution of a specific number of messages.
fn test_subnet_callback_soft_cap_impl(
    subnet_callback_soft_cap: usize,
    canister_callback_quota: usize,
    expected_message_executions: u64,
) {
    let mut test = SchedulerTestBuilder::new()
        .with_subnet_callback_soft_limit(subnet_callback_soft_cap)
        .with_canister_guaranteed_callback_quota(canister_callback_quota)
        .build();

    for _ in 0..2 {
        let canister = test.create_canister();
        test.send_ingress(
            canister,
            ingress(1).call(
                other_side(canister, 1).call(other_side(canister, 1), on_response(1)),
                on_response(1),
            ),
        );
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        expected_message_executions
    );
}

#[test]
fn subnet_callback_soft_cap_exceeded() {
    // Given a shared pool size of 2 callbacks, the canisters should be able to
    // execute the first call but not the second one (i.e. 3 messages each).
    let subnet_callback_soft_cap = 2;
    let canister_callback_quota = 0;
    test_subnet_callback_soft_cap_impl(subnet_callback_soft_cap, canister_callback_quota, 6);
}

#[test]
fn subnet_callback_soft_cap_not_exceeded() {
    // Given a shared pool of 3 callbacks, the canisters should each be able to
    // execute both their calls (5 messages each). This is because each of the 2
    // execution threads is allowed full use of the remaining pool (1 callback).
    let subnet_callback_soft_cap = 3;
    let canister_callback_quota = 0;
    test_subnet_callback_soft_cap_impl(subnet_callback_soft_cap, canister_callback_quota, 10);
}

#[test]
fn subnet_callback_soft_cap_ignored() {
    // A shared pool size of 2 callbacks (which would prevent the canisters from
    // making a second call) is ignored if the canisters have available callback
    // quota (with each canister executing 2 calls, i.e. 5 messages).
    let subnet_callback_soft_cap = 2;
    let canister_callback_quota = 10;
    test_subnet_callback_soft_cap_impl(subnet_callback_soft_cap, canister_callback_quota, 10);
}

#[test]
fn dont_execute_any_canisters_if_not_enough_instructions_in_round() {
    let instructions_per_message = NumInstructions::from(5);
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: instructions_per_message - NumInstructions::from(1),
            max_instructions_per_message: instructions_per_message,
            max_instructions_per_slice: instructions_per_message,
            max_instructions_per_install_code_slice: instructions_per_message,
            ..zero_instruction_overhead_config()
        })
        .build();

    // Bump up the round number to 1.
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    for _ in 0..3 {
        let canister = test.create_canister();
        test.send_ingress(canister, ingress(instructions_per_message.get()));
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    for canister_state in test.state().canisters_iter() {
        let system_state = &canister_state.system_state;
        assert_eq!(system_state.queues().ingress_queue_size(), 1);
        assert!(!test.was_fully_executed(canister_state.canister_id()));
        assert_eq!(system_state.canister_metrics().rounds_scheduled(), 0);
        assert_eq!(system_state.canister_metrics().executed(), 0);
        assert_eq!(
            system_state
                .canister_metrics()
                .interrupted_during_execution(),
            0
        );
    }
}

#[test]
fn can_execute_messages_with_just_enough_instructions() {
    // In this test we have 3 canisters with 1 message each and the maximum allowed
    // round cycles is 3 times the instructions consumed by each message. Thus, we
    // expect that we have just enough instructions to execute all messages.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: NumInstructions::from(50 * 3),
            max_instructions_per_message: NumInstructions::from(50),
            max_instructions_per_slice: NumInstructions::from(50),
            max_instructions_per_install_code_slice: NumInstructions::from(50),
            ..zero_instruction_overhead_config()
        })
        .build();

    // Bump the round number up to 1.
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    let num_canisters = 3;
    for _ in 0..num_canisters {
        let canister = test.create_canister();
        test.send_ingress(canister, ingress(50));
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    for canister_state in test.state().canisters_iter() {
        let system_state = &canister_state.system_state;
        assert_eq!(system_state.queues().ingress_queue_size(), 0);
        assert!(test.was_fully_executed(canister_state.canister_id()));
        assert_eq!(system_state.canister_metrics().rounds_scheduled(), 1);
        assert_eq!(system_state.canister_metrics().executed(), 1);
        assert_eq!(
            system_state
                .canister_metrics()
                .interrupted_during_execution(),
            0
        );
    }

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        3
    );
    assert_eq!(
        test.state().metadata.subnet_metrics.num_canisters,
        num_canisters
    );
}

#[test]
fn max_canisters_per_round() {
    fn run(canisters_with_no_cycles: usize, canisters_with_cycles: usize) -> usize {
        let mut test = SchedulerTestBuilder::new()
            .with_scheduler_config(SchedulerConfig {
                scheduler_cores: 2,
                max_instructions_per_round: 100.into(),
                max_instructions_per_message: 10.into(),
                max_instructions_per_slice: 10.into(),
                max_instructions_per_install_code_slice: 10.into(),
                instruction_overhead_per_execution: 0.into(),
                instruction_overhead_per_canister: 10.into(),
                ..SchedulerConfig::application_subnet()
            })
            .build();

        // Bump up the round number to 1.
        test.execute_round(ExecutionRoundType::OrdinaryRound);

        for _ in 0..canisters_with_no_cycles {
            let canister_id = test.create_canister_with(
                Cycles::new(0),
                ComputeAllocation::zero(),
                MemoryAllocation::default(),
                None,
                None,
                None,
            );
            test.send_ingress(canister_id, ingress(10));
        }
        for _ in 0..canisters_with_cycles {
            let canister_id = test.create_canister();
            test.send_ingress(canister_id, ingress(10));
        }

        test.execute_round(ExecutionRoundType::OrdinaryRound);

        test.state()
            .canisters_iter()
            .filter(|canister| canister.system_state.queues().ingress_queue_size() == 0)
            .count()
    }

    // In this test we have 200 canisters with one input message each. Each
    // message uses 10 instructions. The canister overhead is also 10
    // instructions. The round limit is 100 instructions. We expect 5
    // canisters to execute per scheduler core.
    let executed_canisters = run(0, 200);
    assert_eq!(executed_canisters, 2 * 5);

    // As 200 canisters do not have enough cycles for the actual execution,
    // we expect the scheduler to try to execute them all with no
    // per-canister overhead.
    let executed_canisters = run(200, 0);
    assert_eq!(executed_canisters, 200);

    // As 200 canisters do not have enough cycles for the actual execution,
    // we expect the scheduler to try to execute them all with no
    // per-canister overhead.
    // Plus, we should be able to execute 5 canisters with overhead 10
    // and 10 instructions on each scheduler core.
    let executed_canisters = run(200, 200);
    assert_eq!(executed_canisters, 200 + 2 * 5);
}

#[test]
fn can_fully_execute_canisters_deterministically_until_out_of_instructions() {
    // In this test we have 5 canisters with 10 input messages each. The maximum
    // instructions that an execution round can consume is 51 (per core). Each
    // message consumes 5 instructions, therefore we can execute fully 1
    // canister per core in one round.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: NumInstructions::from(51),
            max_instructions_per_message: NumInstructions::from(5),
            max_instructions_per_slice: NumInstructions::from(5),
            max_instructions_per_install_code_slice: NumInstructions::from(5),
            ..zero_instruction_overhead_config()
        })
        .build();

    // Bump up the round number to 1.
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    let num_canisters = 5;
    for _ in 0..num_canisters {
        let canister = test.create_canister();
        for _ in 0..10 {
            test.send_ingress(canister, ingress(5));
        }
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    let mut executed_canisters = 0;
    for canister in test.state().canisters_iter() {
        if canister.system_state.queues().ingress_queue_size() == 0 {
            assert!(test.was_fully_executed(canister.canister_id()));
            executed_canisters += 1;
        } else {
            assert_eq!(canister.system_state.queues().ingress_queue_size(), 10);
            assert!(!test.was_fully_executed(canister.canister_id()));
        }
    }
    assert_eq!(executed_canisters, 2);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        20
    );
    assert_eq!(
        test.state().metadata.subnet_metrics.num_canisters,
        num_canisters
    );
}

#[test]
fn can_execute_messages_from_multiple_canisters_until_out_of_instructions() {
    // In this test we have 2 canisters with 10 input messages each. The maximum
    // instructions that an execution round can consume is 18 (per core). Each core
    // executes 1 canister until we don't have any instructions left anymore. Since
    // each message consumes 5 instructions, we can execute 3 messages from each
    // canister.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: NumInstructions::from(18),
            max_instructions_per_message: NumInstructions::from(5),
            max_instructions_per_slice: NumInstructions::from(5),
            max_instructions_per_install_code_slice: NumInstructions::from(5),
            ..zero_instruction_overhead_config()
        })
        .build();

    // Bump up the round number to 1.
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    let num_canisters = 2;
    for _ in 0..2 {
        let canister = test.create_canister();
        for _ in 0..10 {
            test.send_ingress(canister, ingress(5));
        }
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    for canister in test.state().canisters_iter() {
        assert_eq!(canister.system_state.queues().ingress_queue_size(), 7);
        assert_ne!(
            canister
                .system_state
                .canister_metrics()
                .interrupted_during_execution(),
            0
        );
        assert!(test.was_fully_executed(canister.canister_id()));
    }

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        6
    );
    assert_eq!(
        test.state().metadata.subnet_metrics.num_canisters,
        num_canisters
    );
}

#[test]
fn subnet_messages_respect_instruction_limit_per_round() {
    // In this test we have a canister with 10 input messages and 20 subnet
    // messages. Each message execution consumes 10 instructions and the round
    // limit is set to 400 instructions.
    // The test expects that subnet messages use about a 1/16 of the round limit
    // and the input messages get the full round limit. More specifically:
    // - 3 subnet messages should run (using 30 out of 400 instructions).
    // - 10 input messages should run (using 100 out of 400 instructions).

    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: NumInstructions::new(400),
            max_instructions_per_message: NumInstructions::new(10),
            max_instructions_per_slice: NumInstructions::new(10),
            max_instructions_per_install_code: NumInstructions::new(10),
            max_instructions_per_install_code_slice: NumInstructions::new(10),
            ..zero_instruction_overhead_config()
        })
        .build();

    let canister = test.create_canister();

    for _ in 0..10 {
        test.send_ingress(canister, ingress(10));
    }

    for _ in 0..20 {
        let install_code = TestInstallCode::Upgrade {
            post_upgrade: instructions(10),
        };
        test.inject_install_code_call_to_ic00(canister, install_code);
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    let metrics = &test.scheduler().metrics;
    assert_eq!(
        metrics.round_inner_subnet_queue.messages.get_sample_sum(),
        3.0
    );
    // 3 subnet messages + 10 input messages
    assert_eq!(metrics.round_inner.messages.get_sample_sum(), 13.0);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        13
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

/// At the end of each inner-loop iteration the scheduler deducts
/// `instruction_overhead_per_canister_for_finalization * num_canisters`
/// from the instruction budget.  With a cross-canister call pattern that
/// normally produces 3 inner-loop iterations (call → response → callback),
/// a large-enough overhead must prevent the callback iteration from running.
#[test]
fn finalization_overhead_per_canister_reduces_instruction_budget() {
    const SLICE: u64 = 10;
    const SLICE_INSTRUCTIONS: NumInstructions = NumInstructions::new(SLICE);

    /// Tests the scheduling and execution of two active canisters (canister0 and
    /// canister1) and one inactive canister. Ignoring overhead it should execute 3
    /// iterations:
    ///
    ///  * Iteration 1: canister0 ingress  (10 instructions)
    ///  * Iteration 2: canister1 call     (10 instructions, inducted from iter 1)
    ///  * Iteration 3: canister0 callback (10 instructions, inducted from iter 2)
    ///
    /// ```text
    /// budget = max_instructions_per_round - max_instructions_per_slice + 1
    ///        = 80 - 10 + 1 = 71
    /// ```
    fn test_sequence(finalization_overhead: NumInstructions, expected_iterations: u64) {
        let config = SchedulerConfig {
            scheduler_cores: 2,
            max_instructions_per_round: SLICE_INSTRUCTIONS * 8,
            max_instructions_per_message: SLICE_INSTRUCTIONS,
            max_instructions_per_slice: SLICE_INSTRUCTIONS,
            max_instructions_per_install_code_slice: SLICE_INSTRUCTIONS,
            instruction_overhead_per_execution: NumInstructions::from(0),
            instruction_overhead_per_canister: NumInstructions::from(0),
            instruction_overhead_per_canister_for_finalization: finalization_overhead,
            ..SchedulerConfig::application_subnet()
        };

        let mut test = SchedulerTestBuilder::new()
            .with_scheduler_config(config)
            .build();
        let canister0 = test.create_canister();
        let canister1 = test.create_canister();
        test.send_ingress(
            canister0,
            ingress(SLICE).call(other_side(canister1, SLICE), on_response(SLICE)),
        );
        let _canister2 = test.create_canister();

        test.execute_round(ExecutionRoundType::OrdinaryRound);

        let metrics = &test.scheduler().metrics;
        assert_eq!(
            metrics.inner_loop_processed_non_zero_inputs_count.get(),
            expected_iterations,
        );
        assert_eq!(
            metrics.inner_round_loop_consumed_max_instructions.get(),
            if expected_iterations == 3 { 0 } else { 1 }
        );
        assert_eq!(
            test.state()
                .metadata
                .subnet_metrics
                .update_transactions_total,
            expected_iterations
        );
    }

    // Baseline: without overhead, the inner loop runs 3 iterations:
    //  * Iteration 1: 71 → 61 (exec) → 61 (overhead)
    //  * Iteration 2: 61 → 51 (exec) → 51 (overhead)
    //  * Iteration 3: 51 → 41 (exec) → 41 (overhead)
    test_sequence(NumInstructions::from(0), 3);

    // With overhead = 10 and 3 canisters, the overhead per iteration is 30:
    //  * Iteration 1: 71 → 61 (exec) → 31 (overhead)
    //  * Iteration 2: 31 → 21 (exec) → -9 (overhead)
    //  * Iteration 3: budget ≤ 0 → break
    //
    // Only 2 iterations execute.
    test_sequence(SLICE_INSTRUCTIONS, 2);
}

fn scheduled_heap_delta_limit_corner_values() -> BoxedStrategy<u64> {
    prop_oneof!(Just(0), Just(5), Just(10), Just(100), Just(u64::MAX)).boxed()
}

fn scheduled_heap_delta_limit_option_values() -> BoxedStrategy<Option<u64>> {
    prop_oneof!(
        Just(None),
        Just(Some(0)),
        Just(Some(5)),
        Just(Some(10)),
        Just(Some(100)),
        Just(Some(u64::MAX))
    )
    .boxed()
}

#[test_strategy::proptest]
fn scheduled_heap_delta_limit_corner_cases(
    #[strategy(scheduled_heap_delta_limit_corner_values())] current_round: u64,
    #[strategy(scheduled_heap_delta_limit_option_values())] next_checkpoint_round: Option<u64>,
    #[strategy(scheduled_heap_delta_limit_option_values())] current_interval_length: Option<u64>,
    #[strategy(scheduled_heap_delta_limit_corner_values())] subnet_heap_delta_capacity: u64,
) {
    let round_summary = if next_checkpoint_round.is_none() || current_interval_length.is_none() {
        None
    } else {
        Some(ExecutionRoundSummary {
            next_checkpoint_round: next_checkpoint_round.unwrap().into(),
            current_interval_length: current_interval_length.unwrap().into(),
        })
    };

    let res = scheduled_heap_delta_limit(
        current_round.into(),
        round_summary.clone(),
        subnet_heap_delta_capacity.into(),
    )
    .get();

    // The result should never exceed the heap delta capacity.
    prop_assert!(res <= subnet_heap_delta_capacity);

    // The result should be just the capacity if the round summary is not defined.
    if round_summary.is_none() {
        prop_assert!(res == subnet_heap_delta_capacity);
    }

    // Otherwise, the result should be scaled proportionally to the current round
    // (see the test below).
}

#[test]
fn end_window_heap_delta_budget_covers_the_slow_end_and_the_checkpoint_round() {
    fn budget(
        current_round: u64,
        next_checkpoint_round: u64,
        current_interval_length: u64,
    ) -> Option<u64> {
        let round_summary = ExecutionRoundSummary {
            next_checkpoint_round: next_checkpoint_round.into(),
            current_interval_length: current_interval_length.into(),
        };
        end_window_heap_delta_budget(
            current_round.into(),
            Some(round_summary),
            NumBytes::new(160),
        )
        .map(|budget| budget.get())
    }

    // A 10-round interval weighs 16 and its last 2 rounds form its slow end (see
    // `scheduled_heap_delta_limit_scaling`). Each of them, and the checkpoint round
    // (which is told the following checkpoint), gets the share of a round weighing
    // 1; the other rounds have no budget of their own.
    assert_eq!(Some(10), budget(0, 10, 9));
    assert_eq!(None, budget(1, 10, 9));
    assert_eq!(None, budget(8, 10, 9));
    assert_eq!(Some(10), budget(9, 10, 9));

    // A 500-round interval weighs 850; its slow end is its last 50 rounds.
    assert_eq!(None, budget(950, 1000, 499));
    assert_eq!(Some(160 / 850), budget(951, 1000, 499));

    // Without checkpoints or a round summary, no round has a budget.
    assert_eq!(None, budget(9, 10, u64::MAX));
    assert_eq!(
        None,
        end_window_heap_delta_budget(9.into(), None, NumBytes::new(160))
    );
}

#[test]
fn scheduled_heap_delta_limit_scaling() {
    fn scheduled_limit(
        current_round: u64,
        next_checkpoint_round: u64,
        current_interval_length: u64,
        subnet_heap_delta_capacity: u64,
    ) -> u64 {
        let round_summary = ExecutionRoundSummary {
            next_checkpoint_round: next_checkpoint_round.into(),
            current_interval_length: current_interval_length.into(),
        };

        scheduled_heap_delta_limit(
            current_round.into(),
            Some(round_summary.clone()),
            subnet_heap_delta_capacity.into(),
        )
        .get()
    }

    // A 10-round interval: its first 2 and last 2 rounds weigh 1, the 6 in between
    // 2, so with a capacity of 16 each unit of weight is 1 byte. Rounds an interval
    // or more before the next checkpoint (checkpoint rounds, which are told the
    // following checkpoint, or invalid summaries) get the whole capacity.
    assert_eq!(16, scheduled_limit(0, 10, 9, 16));
    assert_eq!(1, scheduled_limit(1, 10, 9, 16));
    assert_eq!(8, scheduled_limit(5, 10, 9, 16));
    assert_eq!(16, scheduled_limit(10, 10, 9, 16));
    assert_eq!(16, scheduled_limit(15, 10, 9, 16));

    // Scaling across checkpoints.
    assert_eq!(15, scheduled_limit(9, 10, 9, 16));
    assert_eq!(16, scheduled_limit(10, 20, 9, 16));
    assert_eq!(1, scheduled_limit(11, 20, 9, 16));
    assert_eq!(8, scheduled_limit(15, 20, 9, 16));

    // Scaling with invalid round summary (`next_checkpoint_round` is 5).
    assert_eq!(8, scheduled_limit(0, 5, 9, 16));
    assert_eq!(16, scheduled_limit(5, 5, 9, 16));
    assert_eq!(16, scheduled_limit(10, 5, 9, 16));
    assert_eq!(16, scheduled_limit(15, 5, 9, 16));

    // Scaling with invalid round summary (`next_checkpoint_round` is 50).
    assert_eq!(16, scheduled_limit(0, 50, 9, 16));
    assert_eq!(16, scheduled_limit(5, 50, 9, 16));
    assert_eq!(16, scheduled_limit(10, 50, 9, 16));
    assert_eq!(16, scheduled_limit(15, 50, 9, 16));
    // No limit until the `next_checkpoint_round` - `current_interval_length`.
    assert_eq!(16, scheduled_limit(40, 50, 9, 16));
    assert_eq!(1, scheduled_limit(41, 50, 9, 16));
    assert_eq!(8, scheduled_limit(45, 50, 9, 16));
    assert_eq!(16, scheduled_limit(50, 50, 9, 16));
    assert_eq!(16, scheduled_limit(55, 50, 9, 16));

    // Without checkpoints (`StateMachine` sets `u64::MAX`), the whole capacity.
    assert_eq!(16, scheduled_limit(5, u64::MAX, u64::MAX, 16));
}

#[test]
fn scheduled_heap_delta_limit_grows_slower_at_both_ends_of_the_interval() {
    let limit = |round: u64, interval_length: u64, capacity: u64| {
        let round_summary = ExecutionRoundSummary {
            next_checkpoint_round: (interval_length + 1).into(),
            current_interval_length: interval_length.into(),
        };
        scheduled_heap_delta_limit(round.into(), Some(round_summary), capacity.into()).get()
    };

    // A 500-round interval: the first 100 rounds and the last 50 weigh 1, the 350
    // in between 2, so each unit of weight is 1/850 of the 850KB capacity, so 1KB.
    // Round 0 is the previous interval's checkpoint round: the whole capacity.
    assert_eq!(limit(0, 499, 850_000), 850_000);
    assert_eq!(limit(1, 499, 850_000), 1_000);
    assert_eq!(limit(100, 499, 850_000), 100_000);
    assert_eq!(limit(101, 499, 850_000), 102_000);
    assert_eq!(limit(450, 499, 850_000), 800_000);
    // Just a sanity check: in production code, the next checkpoint round is always
    // beyond the current round.
    assert_eq!(limit(500, 499, 850_000), 850_000);

    // A 200-round interval: still the last 50 rounds, but only the first 40, so
    // each weight is 1/310 of the capacity.
    assert_eq!(limit(40, 199, 310_000), 40_000);
    assert_eq!(limit(150, 199, 310_000), 260_000);
    assert_eq!(limit(200, 199, 310_000), 310_000);

    // Strictly increasing within an interval, starting with round 1 (after the
    // previous interval's checkpoint round).
    for interval_length in [9, 199, 499] {
        for round in 1..=interval_length {
            assert!(
                limit(round, interval_length, 1_000_000)
                    < limit(round + 1, interval_length, 1_000_000)
            );
        }
    }
}

#[test]
fn heap_delta_is_summed_across_threads() {
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            ..SchedulerConfig::application_subnet()
        })
        .build();

    let a = test.create_canister();
    let b = test.create_canister();

    // Each canister runs on a separate thread and dirties a different number
    // of pages so we can distinguish them in the sum.
    test.send_ingress(a, ingress(10).dirty_pages(3));
    test.send_ingress(b, ingress(10).dirty_pages(5));
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    assert_eq!(test.ingress_queue_size(a), 0);
    assert_eq!(test.ingress_queue_size(b), 0);
    assert_eq!(
        test.state().metadata.heap_delta_estimate,
        NumBytes::new(ic_sys::PAGE_SIZE as u64) * 8, // 3 + 5 pages
    );
}

#[test]
fn later_canister_on_thread_is_skipped_when_heap_delta_per_iteration_is_exceeded() {
    let page_size = NumBytes::new(ic_sys::PAGE_SIZE as u64);
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            max_heap_delta_per_iteration: page_size,
            ..SchedulerConfig::application_subnet()
        })
        .build();

    // With 3 canisters and 2 cores, at least one core gets 2 canisters.
    // Each canister has a message that dirties 2 pages. Because the
    // per-iteration heap delta limit is 1 page, the first canister on each
    // core exceeds the limit. The second canister sharing a core is then
    // skipped by the outer loop in `execute_canisters_on_thread`.
    let a = test.create_canister();
    let b = test.create_canister();
    let c = test.create_canister();
    test.send_ingress(a, ingress(10).dirty_pages(2));
    test.send_ingress(b, ingress(10).dirty_pages(2));
    test.send_ingress(c, ingress(10).dirty_pages(2));

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    // Two canisters execute (one per core); the third is skipped.
    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        2
    );
    assert_eq!(
        test.ingress_queue_size(a) + test.ingress_queue_size(b) + test.ingress_queue_size(c),
        1,
        "exactly one canister should still have its message queued"
    );
}

/// The scheduler recomputes `subnet_available_memory` from the replicated
/// state at the start of every inner-loop iteration after the first. This
/// test verifies that the refresh works correctly for the
/// `guaranteed_response_message_memory` component:
///
/// * Two canisters A and B, with `scheduler_cores = 2` (one canister per
///   core). Subnet memory capacity is set to 4 pages plus
///   the size of the canister WASM for canisters A and B.
///
/// * 2 ingress messages are sent to A. Each ingress allocates 1 page, then
///   makes one call to A and one call to B (2 pages allocated, 2 available).
///
/// * The two available pages are distributed to the 2 cores, 1 page each.
///
/// * In iteration 2, the 4 downstream calls (2 on A, 2 on B) each attempt to
///   allocate 1 page. With only 1 page of available memory per core — enough
///   for only the first call to each canister, the second call fails with
///   `OutOfMemory` and gets rolled back.
///
/// Without the refresh, each core would still see the stale beginning-of-round
/// value of 2 available pages per core (4 total), executing both downstream
/// calls and exceeding the 4 page capacity.
#[test]
fn subnet_available_memory_is_refreshed_between_iterations() {
    const SLICE: u64 = 10;
    fn pages_into_bytes(pages: usize) -> NumBytes {
        num_bytes_try_from(NumWasmPages::new(pages)).unwrap()
    }

    let subnet_memory_capacity = pages_into_bytes(4).get() + (2 * EMPTY_WASM.len() as u64);
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            scheduler_cores: 2,
            // Just enough instructions for 2 iterations of 2 messages each.
            max_instructions_per_round: NumInstructions::from(SLICE * 4),
            max_instructions_per_message: NumInstructions::from(SLICE),
            max_instructions_per_slice: NumInstructions::from(SLICE),
            max_instructions_per_install_code_slice: NumInstructions::from(SLICE),
            ..zero_instruction_overhead_config()
        })
        .with_subnet_memory_capacity(subnet_memory_capacity)
        .build();

    let a = test.create_canister_without_log_memory();
    let b = test.create_canister_without_log_memory();

    for _ in 0..2 {
        // Each ingress, A allocates 1 page, then calls A and B.
        // In each of these calls, the callee tries to allocate 1 page.
        test.send_ingress(
            a,
            ingress(SLICE)
                .allocate_pages(1)
                .call(other_side(a, SLICE).allocate_pages(1), on_response(SLICE))
                .call(other_side(b, SLICE).allocate_pages(1), on_response(SLICE)),
        );
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    // The inner loop should have run exactly 2 iterations:
    //   iter 1 — A processes 2 ingress (20 instr on core 0)
    //   iter 2 — A processes 2 calls, B processes 2 calls (20 instr per core)
    let metrics = &test.scheduler().metrics;
    assert_eq!(metrics.inner_loop_processed_non_zero_inputs_count.get(), 2);

    // 6 messages executed in total: 2 ingress + 4 calls (2 succeed, 2 fail).
    assert_eq!(metrics.round_inner.messages.get_sample_sum(), 6.0);

    // 3 pages allocated by A, 1 page allocated by B.
    assert_eq!(
        test.canister_state(a).memory_usage(),
        pages_into_bytes(3) + NumBytes::new(EMPTY_WASM.len() as u64)
    );
    assert_eq!(
        test.canister_state(b).memory_usage(),
        pages_into_bytes(1) + NumBytes::new(EMPTY_WASM.len() as u64)
    );
}
