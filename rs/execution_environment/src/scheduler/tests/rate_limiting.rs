//! Tests for heap delta and install code instruction rate limiting.

use super::super::test_utilities::{
    SchedulerTest, SchedulerTestBuilder, TestInstallCode, ingress, instructions, on_response,
    other_side,
};
use super::super::*;
use super::zero_instruction_overhead_config;
use candid::Encode;
use ic_config::subnet_config::SchedulerConfig;
use ic_management_canister_types_private::{CanisterIdRecord, EmptyBlob, Method, Payload as _};
use ic_registry_subnet_type::SubnetType;
use ic_types::NumBytes;
use ic_types::messages::Payload;

const PAGE_SIZE: NumBytes = NumBytes::new(ic_sys::PAGE_SIZE as u64);

const M: usize = 1_000_000;
const B: usize = 1_000 * M;

#[test]
fn stops_executing_messages_when_heap_delta_capacity_reached() {
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            subnet_heap_delta_capacity: NumBytes::from(10),
            ..SchedulerConfig::application_subnet()
        })
        .build();

    let canister_id = test.create_canister();
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 0);

    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 1);
    assert_eq!(
        test.scheduler()
            .metrics
            .round_skipped_due_to_current_heap_delta_above_limit
            .get(),
        1
    );

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        2
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

/// The heap delta limit is checked only after the consensus queue has been
/// drained, so a skipped round still has to count the messages it drained.
#[test]
fn heap_delta_limit_still_counts_drained_consensus_queue_messages() {
    use super::make_ecdsa_key_id;
    use ic_error_types::RejectCode;
    use ic_management_canister_types_private::{
        DerivationPath, MasterPublicKeyId, SignWithECDSAArgs,
    };
    use ic_types::batch::ConsensusResponse;
    use ic_types::messages::RejectContext;

    fn rounds_skipped(test: &SchedulerTest) -> u64 {
        test.scheduler()
            .metrics
            .round_skipped_due_to_current_heap_delta_above_limit
            .get()
    }

    let ecdsa_key_id = make_ecdsa_key_id(0);
    let mut test = SchedulerTestBuilder::new()
        .with_chain_keys(vec![MasterPublicKeyId::Ecdsa(ecdsa_key_id.clone())])
        .with_scheduler_config(SchedulerConfig {
            subnet_heap_delta_capacity: NumBytes::from(10),
            ..SchedulerConfig::application_subnet()
        })
        .build();

    let canister_id = test.create_canister();
    test.inject_call_to_ic00(
        Method::SignWithECDSA,
        Encode!(&SignWithECDSAArgs {
            message_hash: [1; 32],
            derivation_path: DerivationPath::new(Vec::new()),
            key_id: ecdsa_key_id,
        })
        .unwrap(),
        test.ecdsa_signature_fee().real(),
        canister_id,
        InputQueueType::RemoteSubnet,
    );
    // Dirtying a page takes the heap delta estimate past the limit above, so
    // that the *next* round is the one that returns early.
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(rounds_skipped(&test), 0);

    let callback_id = *test
        .state()
        .signature_request_contexts()
        .keys()
        .next()
        .expect("the signing request should have created a context");
    test.state_mut()
        .consensus_queue
        .push(ConsensusResponse::new(
            callback_id,
            Payload::Reject(RejectContext::new(RejectCode::SysFatal, "")),
        ));

    let before = test.state().metadata.subnet_metrics.clone();

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    assert_eq!(rounds_skipped(&test), 1);
    // The response was drained despite the round being skipped.
    assert!(test.state().signature_request_contexts().is_empty());

    let after = &test.state().metadata.subnet_metrics;
    assert_eq!(
        after.update_transactions_total,
        before.update_transactions_total + 1
    );
}

/// The counter tracks the round histogram across ordinary rounds too.
#[test]
fn round_instructions_total_tracks_the_round_histogram() {
    use ic_test_utilities_metrics::fetch_histogram_stats;
    use more_asserts::assert_gt;

    let mut test = SchedulerTestBuilder::new().build();
    let canister_id = test.create_canister();

    for _ in 0..3 {
        test.send_ingress(canister_id, ingress(1000));
        test.execute_round(ExecutionRoundType::OrdinaryRound);

        let observed =
            fetch_histogram_stats(test.metrics_registry(), "execution_round_instructions")
                .unwrap()
                .sum as u64;
        assert_eq!(
            test.state()
                .metadata
                .subnet_metrics
                .round_instructions_total,
            observed
        );
    }
    assert_gt!(
        test.state()
            .metadata
            .subnet_metrics
            .round_instructions_total,
        0
    );
}

#[test]
fn restarts_executing_messages_after_checkpoint_when_heap_delta_capacity_reached() {
    fn rounds_skipped_metric(test: &SchedulerTest) -> u64 {
        test.scheduler()
            .metrics
            .round_skipped_due_to_current_heap_delta_above_limit
            .get()
    }

    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            subnet_heap_delta_capacity: NumBytes::from(10),
            ..SchedulerConfig::application_subnet()
        })
        .build();

    let canister_id = test.create_canister();
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 0);
    assert_ne!(NumBytes::from(0), test.state().metadata.heap_delta_estimate);

    // Enqueue a message and execute a round. The round should be skipped due to
    // exceeding the heap delta capacity; and the message should still be enqueued.
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 1);
    assert_eq!(rounds_skipped_metric(&test), 1);
    assert_ne!(NumBytes::from(0), test.state().metadata.heap_delta_estimate);

    // Execute a checkpoint round. The round should still be skipped, but the heap
    // delta estimate should be reset.
    test.execute_round(ExecutionRoundType::CheckpointRound);
    assert_eq!(NumBytes::from(0), test.state().metadata.heap_delta_estimate);
    assert_eq!(test.ingress_queue_size(canister_id), 1);
    assert_eq!(rounds_skipped_metric(&test), 2);

    // A new round execution should finally execute the message.
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 0);
    assert_eq!(rounds_skipped_metric(&test), 2);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        3
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

#[test]
#[cfg(not(all(target_arch = "aarch64", target_vendor = "apple")))]
fn smooth_heap_delta_rate_limiting() {
    // Create scheduler test allowing one dirty page per round.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            subnet_heap_delta_capacity: PAGE_SIZE * 10,
            ..SchedulerConfig::application_subnet()
        })
        .with_round_summary(ExecutionRoundSummary {
            next_checkpoint_round: 10.into(),
            current_interval_length: 9.into(),
        })
        .build();

    let canister_id = test.create_canister();
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    // Both messages should be executed.
    assert_eq!(test.ingress_queue_size(canister_id), 0);

    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    test.send_ingress(canister_id, ingress(10).dirty_pages(1));
    // The execution should be rate limited in the next two rounds. The rounds of
    // this 10-round interval weigh 1, 1, 2, 2, 2, 2, 2, 2, 1, 1 (see
    // `scheduled_heap_delta_limit`), so after one and two rounds 1/16 and 2/16 of
    // the capacity are available, less than the 2 pages (a fifth) dirtied.
    for skipped in 1..=2 {
        test.execute_round(ExecutionRoundType::OrdinaryRound);
        assert_eq!(test.ingress_queue_size(canister_id), 2);
        assert_eq!(
            test.scheduler()
                .metrics
                .round_skipped_due_to_current_heap_delta_above_limit
                .get(),
            skipped
        );
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);
    // After three rounds, 4/16 of the capacity are available: the previous
    // messages should be executed in this round.
    assert_eq!(test.ingress_queue_size(canister_id), 0);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        4
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

#[test]
#[cfg(not(all(target_arch = "aarch64", target_vendor = "apple")))]
fn smooth_heap_delta_rate_limiting_reaches_the_limit() {
    let rounds = 10;
    // Create scheduler test allowing two dirty page per round.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            subnet_heap_delta_capacity: PAGE_SIZE * rounds * 2,
            max_heap_delta_per_iteration: PAGE_SIZE,
            ..SchedulerConfig::application_subnet()
        })
        .with_round_summary(ExecutionRoundSummary {
            next_checkpoint_round: rounds.into(),
            current_interval_length: (rounds - 1).into(),
        })
        .build();
    let canister_id = test.create_canister();

    // Each message dirties 4 pages, so only half of them should be executed. The
    // rounds of this 10-round interval weigh 1, 1, 2, 2, 2, 2, 2, 2, 1, 1 (see
    // `scheduled_heap_delta_limit`), so with one message executed per round at
    // most (`max_heap_delta_per_iteration`), they run in rounds 0, 3, 5, 6 and 8:
    // whenever the heap delta so far is below the limit.
    let executed_after_round = [1, 1, 1, 2, 2, 3, 4, 4, 5, 5];
    for executed in executed_after_round {
        test.send_ingress(canister_id, ingress(10).dirty_pages(4));
        test.execute_round(ExecutionRoundType::OrdinaryRound);
        assert_eq!(
            test.state()
                .metadata
                .subnet_metrics
                .update_transactions_total,
            executed
        );
    }
    // Only half of the messages should be executed.
    assert_eq!(test.ingress_queue_size(canister_id), rounds as usize / 2);
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

#[test]
#[cfg(not(all(target_arch = "aarch64", target_vendor = "apple")))]
fn rounds_before_checkpoint_pay_back_heap_delta_beyond_their_budget() {
    fn rounds_skipped_for_debt(test: &SchedulerTest) -> u64 {
        test.scheduler()
            .metrics
            .round_skipped_due_to_heap_delta_debt
            .get()
    }

    // A 20-round interval weighs 31 and its last 5 rounds form its slow end (see
    // `end_window_heap_delta_budget`), so each of them gets 2 pages. The next
    // checkpoint is 3 rounds away, so every round is in the slow end, with the
    // scheduled limit far above the heap delta.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            subnet_heap_delta_capacity: PAGE_SIZE * 62,
            max_heap_delta_per_iteration: PAGE_SIZE,
            ..SchedulerConfig::application_subnet()
        })
        .with_round_summary(ExecutionRoundSummary {
            next_checkpoint_round: 3.into(),
            current_interval_length: 19.into(),
        })
        .build();
    let canister_id = test.create_canister();

    // Each message dirties 6 pages, 4 beyond the round's budget, which the next 2
    // rounds pay back by being skipped.
    let executed_after_round = [1, 1, 1, 2, 2, 2];
    for executed in executed_after_round {
        test.send_ingress(canister_id, ingress(10).dirty_pages(6));
        test.execute_round(ExecutionRoundType::OrdinaryRound);
        assert_eq!(
            test.state()
                .metadata
                .subnet_metrics
                .update_transactions_total,
            executed
        );
    }
    assert_eq!(rounds_skipped_for_debt(&test), 4);
    assert_eq!(test.state().metadata.heap_delta_debt, NumBytes::new(0));

    // A debt left at the checkpoint is dropped with the heap delta estimate.
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.state().metadata.heap_delta_debt, PAGE_SIZE * 4);
    test.execute_round(ExecutionRoundType::CheckpointRound);
    assert_eq!(rounds_skipped_for_debt(&test), 5);
    assert_eq!(test.state().metadata.heap_delta_debt, NumBytes::new(0));
}

#[test]
#[cfg(not(all(target_arch = "aarch64", target_vendor = "apple")))]
fn smooth_heap_delta_rate_limiting_for_two_canisters() {
    // Create scheduler test allowing one dirty page per round.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            subnet_heap_delta_capacity: PAGE_SIZE * 10,
            ..SchedulerConfig::application_subnet()
        })
        .with_round_summary(ExecutionRoundSummary {
            next_checkpoint_round: 10.into(),
            current_interval_length: 9.into(),
        })
        .build();

    let a_id = test.create_canister();
    let b_id = test.create_canister();
    test.send_ingress(a_id, ingress(10).dirty_pages(1));
    test.send_ingress(b_id, ingress(10).dirty_pages(1));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    // Both messages should be executed.
    assert_eq!(test.ingress_queue_size(a_id), 0);
    assert_eq!(test.ingress_queue_size(b_id), 0);

    test.send_ingress(a_id, ingress(10).dirty_pages(1));
    test.send_ingress(b_id, ingress(10).dirty_pages(1));
    // The execution should be rate limited in the next two rounds for both
    // canisters. The rounds of this 10-round interval weigh 1, 1, 2, 2, 2, 2, 2,
    // 2, 1, 1 (see `scheduled_heap_delta_limit`), so after one and two rounds
    // 1/16 and 2/16 of the capacity are available, less than the 2 pages (a
    // fifth) dirtied.
    for skipped in 1..=2 {
        test.execute_round(ExecutionRoundType::OrdinaryRound);
        assert_eq!(test.ingress_queue_size(a_id), 1);
        assert_eq!(test.ingress_queue_size(b_id), 1);
        assert_eq!(
            test.scheduler()
                .metrics
                .round_skipped_due_to_current_heap_delta_above_limit
                .get(),
            skipped
        );
    }

    test.execute_round(ExecutionRoundType::OrdinaryRound);
    // After three rounds, 4/16 of the capacity are available: the previous
    // messages should be executed in this round.
    assert_eq!(test.ingress_queue_size(a_id), 0);
    assert_eq!(test.ingress_queue_size(b_id), 0);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        4
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 2);
}

#[test]
#[cfg(not(all(target_arch = "aarch64", target_vendor = "apple")))]
fn system_subnets_are_rate_limited_like_application_subnets() {
    const GIB: u64 = 1024 * 1024 * 1024;

    // Whether each of the first 100 rounds of a 200-round interval is skipped on a
    // subnet of `subnet_type` while a canister dirties 2 GiB per round.
    fn skipped_rounds(subnet_type: SubnetType) -> Vec<bool> {
        let mut test = SchedulerTestBuilder::new()
            .with_subnet_type(subnet_type)
            .with_round_summary(ExecutionRoundSummary {
                next_checkpoint_round: 200.into(),
                current_interval_length: 199.into(),
            })
            .build();
        let canister_id = test.create_canister();
        let skipped = |test: &SchedulerTest| {
            test.scheduler()
                .metrics
                .round_skipped_due_to_current_heap_delta_above_limit
                .get()
        };
        (0..100)
            .map(|_| {
                let skipped_before = skipped(&test);
                test.send_ingress(
                    canister_id,
                    ingress(10).dirty_pages((2 * GIB / PAGE_SIZE.get()) as usize),
                );
                test.execute_round(ExecutionRoundType::OrdinaryRound);
                skipped(&test) > skipped_before
            })
            .collect()
    }

    let system = skipped_rounds(SubnetType::System);
    // The first round runs, then the subnet gets ahead of the schedule.
    assert!(!system[0]);
    assert!(system.contains(&true));
    assert_eq!(system, skipped_rounds(SubnetType::Application));
}

#[test]
fn canister_gets_heap_delta_rate_limited() {
    let mut test = SchedulerTestBuilder::new()
        .with_rate_limiting_of_heap_delta()
        .build();
    let heap_delta_rate_limit = SchedulerConfig::application_subnet().heap_delta_rate_limit;

    // Execute a message that produces just under 3 rounds worth of heap delta.
    let canister_id = test.create_canister();
    test.send_ingress(
        canister_id,
        ingress(10).dirty_pages(3 * (heap_delta_rate_limit / PAGE_SIZE) as usize - 1),
    );
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 0);

    // Current heap delta debit is over the limit, so the canister shouldn't run.
    test.send_ingress(canister_id, ingress(10));
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 1);

    // After one more round of credits we should be below the limit and able to run.
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    assert_eq!(test.ingress_queue_size(canister_id), 0);

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        2
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

/// A bug in the first implementation of heap delta rate limiting would prevent
/// a canister which generates heap delta from running after the second
/// iteration, even if it was below the limit. This test verifies that a
/// canister generating small heap deltas can run in many iterations.
#[test]
fn canister_can_run_for_multiple_iterations() {
    // Create a canister which sends a message to itself on each iteration.
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            // The number of instructions will limit the canister to running at most 6 times.
            max_instructions_per_round: NumInstructions::new(300),
            max_instructions_per_message: NumInstructions::new(50),
            max_instructions_per_slice: NumInstructions::new(50),
            max_instructions_per_install_code_slice: NumInstructions::new(50),
            ..zero_instruction_overhead_config()
        })
        .build();

    let canister = test.create_canister();

    let mut call = other_side(canister, 50).dirty_pages(1);
    for _ in 0..10 {
        call = other_side(canister, 50)
            .dirty_pages(1)
            .call(call, on_response(0));
    }

    test.send_ingress(canister, ingress(50).call(call, on_response(0)));
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    // Verify that we actually ran 6 iterations.
    assert_eq!(
        test.scheduler()
            .metrics
            .inner_loop_processed_non_zero_inputs_count
            .get(),
        6
    );

    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .update_transactions_total,
        6
    );
    assert_eq!(test.state().metadata.subnet_metrics.num_canisters, 1);
}

#[test]
#[cfg(not(all(target_arch = "aarch64", target_vendor = "apple")))]
fn heap_delta_rate_limiting_metrics_recorded() {
    let scheduler_config = SchedulerConfig::application_subnet();
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(scheduler_config.clone())
        .with_rate_limiting_of_heap_delta()
        .build();

    // One canister starts with a heap delta already above the limit, so it should
    // be rate limited throughout the round.
    let canister0 = test.create_canister();
    test.canister_state_mut(canister0)
        .scheduler_state
        .heap_delta_debit = scheduler_config.heap_delta_rate_limit;
    // Add it to the subnet schedule.
    test.state_mut().canister_priority_mut(canister0);
    test.send_ingress(canister0, ingress(1).dirty_pages(1));

    let canister1 = test.create_canister();
    test.send_ingress(canister1, ingress(1).dirty_pages(1));

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    let metrics = &test.scheduler().metrics;
    assert_eq!(metrics.canister_heap_delta_debits.get_sample_count(), 2);
    assert_eq!(
        metrics.canister_heap_delta_debits.get_sample_sum() as u64,
        scheduler_config.heap_delta_rate_limit.get() + 4096
    );
    assert_eq!(
        metrics
            .heap_delta_rate_limited_canisters_per_round
            .get_sample_count(),
        1
    );
    assert_eq!(
        metrics
            .heap_delta_rate_limited_canisters_per_round
            .get_sample_sum() as u64,
        1
    );
}

#[test]
fn heap_delta_rate_limiting_disabled() {
    let mut test = SchedulerTestBuilder::new().build();

    let canister0 = test.create_canister();
    test.send_ingress(canister0, ingress(1).dirty_pages(1));

    let canister1 = test.create_canister();
    test.send_ingress(canister1, ingress(1).dirty_pages(1));

    test.execute_round(ExecutionRoundType::OrdinaryRound);

    let metrics = &test.scheduler().metrics;
    assert_eq!(metrics.canister_heap_delta_debits.get_sample_count(), 2);
    assert_eq!(metrics.canister_heap_delta_debits.get_sample_sum(), 0.0);
    assert_eq!(
        metrics
            .heap_delta_rate_limited_canisters_per_round
            .get_sample_count(),
        1
    );
    assert_eq!(
        metrics
            .heap_delta_rate_limited_canisters_per_round
            .get_sample_sum() as u64,
        0
    );
}

#[test]
fn rate_limiting_of_install_code() {
    let mut test = SchedulerTestBuilder::new()
        .with_scheduler_config(SchedulerConfig {
            max_instructions_per_round: NumInstructions::from(5 * B as u64),
            max_instructions_per_slice: NumInstructions::from(5 * B as u64),
            max_instructions_per_install_code: NumInstructions::from(20 * B as u64),
            max_instructions_per_install_code_slice: NumInstructions::from(5 * B as u64),
            install_code_rate_limit: NumInstructions::from(2 * B as u64),
            ..zero_instruction_overhead_config()
        })
        .with_rate_limiting_of_instructions()
        .build();

    let canister = test.create_canister();

    // First install code after uninstalling the existing code.
    // It consumes 10B instructions and rate limits the subsequent calls.
    let payload = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    test.inject_call_to_ic00(
        Method::UninstallCode,
        payload,
        Cycles::zero(),
        test.xnet_canister_id(),
        InputQueueType::RemoteSubnet,
    );
    let install_code = TestInstallCode::Install {
        init: instructions(10 * B as u64),
    };
    test.inject_install_code_call_to_ic00(canister, install_code);
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    let responses = test.get_responses_to_injected_calls();
    assert_eq!(
        &responses[0].response_payload,
        &Payload::Data(EmptyBlob.encode())
    );
    assert_eq!(
        &responses[1].response_payload,
        &Payload::Data(EmptyBlob.encode())
    );

    // Try upgrading the canister. It should fail because the canister is rate
    // limited.
    let upgrade = TestInstallCode::Upgrade {
        post_upgrade: instructions(10 * B as u64),
    };
    test.inject_install_code_call_to_ic00(canister, upgrade);
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    let response = test.get_responses_to_injected_calls().pop().unwrap();
    match response.response_payload {
        Payload::Data(_) => unreachable!("Expected a reject response"),
        Payload::Reject(reject) => {
            assert!(
                reject
                    .message()
                    .contains("is rate limited because it executed too many instructions"),
                "{}",
                reject.message()
            );
        }
    };

    test.execute_round(ExecutionRoundType::OrdinaryRound);
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    test.execute_round(ExecutionRoundType::OrdinaryRound);

    // After the previous round the canister is no longer rate limited.
    // Upgrading should succeed now.
    let upgrade = TestInstallCode::Upgrade {
        post_upgrade: instructions(10 * B as u64),
    };
    test.inject_install_code_call_to_ic00(canister, upgrade);
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    test.execute_round(ExecutionRoundType::OrdinaryRound);
    let response = test.get_responses_to_injected_calls().pop().unwrap();
    assert_eq!(response.response_payload, Payload::Data(EmptyBlob.encode()));
}
