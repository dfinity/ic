/* tag::catalog[]
Title:: HTTP streams: bulk transfers and a two-way exchange

Goal:: Measure how fast a stream moves data when a canister drives it as fast as it can, and show
that a canister can talk to a server in both directions over one HTTP request.

Runbook::
1. Set up an IC with an application subnet that has HTTP outcalls, and httpbin on a universal VM.
2. Install a canister that drives streams on its own.
3. Download 10 MB with the default 1 MiB inbox and 100 MB with a 10 MiB inbox. The canister checks
   every byte against a test pattern.
4. Upload 10 MB with the default 1 MiB outbox and 100 MB with a 10 MiB outbox. The server checks
   every byte against the pattern.
5. Over one POST whose body stays open, write 20 lines one at a time, each once the server has
   echoed the one before.

Success::
1. Every transfer delivers all of its bytes unchanged. The test logs how fast each one went.
2. Every line comes back, in order. The test logs how long each round trip took.

end::catalog[] */

use anyhow::Result;
use candid::{Decode, Encode, Principal};
use canister_http::{get_node_snapshots, get_universal_vm_address, setup_without_canisters};
use http_streams_canister_types::Report;
use ic_agent::Agent;
use ic_agent::agent::status::Value;
use ic_system_test_driver::driver::group::SystemTestGroup;
use ic_system_test_driver::driver::test_env::TestEnv;
use ic_system_test_driver::driver::test_env_api::HasPublicApiUrl;
use ic_system_test_driver::systest;
use ic_system_test_driver::util::block_on;
use slog::{Logger, info};
use std::time::{Duration, Instant};

const MB: u64 = 1_000_000;
const MIB: u64 = 1 << 20;
/// The lines of the two-way exchange.
const ROUND_TRIPS: u32 = 20;

fn main() -> Result<()> {
    SystemTestGroup::new()
        .with_setup(setup_without_canisters)
        .add_test(systest!(test))
        .with_timeout_per_test(Duration::from_secs(40 * 60))
        .with_overall_timeout(Duration::from_secs(50 * 60))
        .execute_from_args()?;
    Ok(())
}

fn test(env: TestEnv) {
    let logger = env.logger();
    let node = get_node_snapshots(&env)
        .next()
        .expect("there is no application node");
    let url = format!("https://[{}]", get_universal_vm_address(&env));
    let canister = node
        .canister_installer_from_env("HTTP_STREAMS_CANISTER_WASM_PATH")
        .with_cycles_amount(1_000_000_000_000_000)
        .block_on_install()
        .expect("failed to install the canister");
    block_on(async {
        let agent = node.build_default_agent_async().await;

        for (size, inbox) in [(10 * MB, MIB), (100 * MB, 10 * MIB)] {
            let name = format!("download of {} MB, {} MiB inbox", size / MB, inbox / MIB);
            let url = format!("{url}/pattern/{size}");
            let arg = Encode!(&url, &inbox).unwrap();
            let (report, rate) = run(&logger, &agent, canister, &name, "start_download", arg).await;
            assert_eq!(report.bytes, size, "{name}");
            assert_eq!(report.first_mismatch, None, "{name}");
            log_transfer(&logger, &name, &report, rate);
        }

        for (size, outbox) in [(10 * MB, MIB), (100 * MB, 10 * MIB)] {
            let name = format!("upload of {} MB, {} MiB outbox", size / MB, outbox / MIB);
            let url = format!("{url}/check_pattern");
            let arg = Encode!(&url, &size, &outbox).unwrap();
            let (report, rate) = run(&logger, &agent, canister, &name, "start_upload", arg).await;
            let check: serde_json::Value = serde_json::from_slice(&report.response)
                .unwrap_or_else(|err| panic!("{name}: unexpected response: {err}"));
            assert_eq!(check["bytes"], size, "{name}");
            assert!(check["first_mismatch"].is_null(), "{name}: {check}");
            log_transfer(&logger, &name, &report, rate);
        }

        let name = format!("ping-pong of {ROUND_TRIPS} lines");
        let url = format!("{url}/echo");
        let arg = Encode!(&url, &ROUND_TRIPS).unwrap();
        let (report, rate) = run(&logger, &agent, canister, &name, "start_ping_pong", arg).await;
        let expected: String = (0..ROUND_TRIPS).map(|i| format!("ping {i}\n")).collect();
        assert_eq!(String::from_utf8_lossy(&report.response), expected);
        let mut seconds: Vec<f64> = report
            .round_trip_ns
            .iter()
            .map(|ns| *ns as f64 / 1e9)
            .collect();
        info!(
            logger,
            "{name}: round trips {:?} s, at {rate:.2} rounds a second",
            seconds
                .iter()
                .map(|s| format!("{s:.1}"))
                .collect::<Vec<_>>(),
        );
        seconds.sort_by(f64::total_cmp);
        let (median, slowest) = (seconds[seconds.len() / 2], seconds[seconds.len() - 1]);
        info!(
            logger,
            "{name}: median round trip {median:.1} s ({:.1} rounds), slowest {slowest:.1} s ({:.1} rounds)",
            median * rate,
            slowest * rate,
        );
    });
}

/// Starts a run of the canister with `method` and `arg`, waits until the
/// canister reports it done, and returns the report and the rounds a second
/// the subnet made meanwhile.
async fn run(
    logger: &Logger,
    agent: &Agent,
    canister: Principal,
    name: &str,
    method: &str,
    arg: Vec<u8>,
) -> (Report, f64) {
    info!(logger, "Starting the {name} ...");
    let (started_height, started) = (certified_height(agent).await, Instant::now());
    agent
        .update(&canister, method)
        .with_arg(arg)
        .call_and_wait()
        .await
        .unwrap_or_else(|err| panic!("{name}: could not start: {err}"));
    let deadline = Instant::now() + Duration::from_secs(15 * 60);
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let reply = agent
            .query(&canister, "report")
            .with_arg(Encode!().unwrap())
            .call()
            .await
            .unwrap_or_else(|err| panic!("{name}: could not get the report: {err}"));
        let report = Decode!(&reply, Report).unwrap();
        if report.done {
            if let Some(err) = &report.error {
                panic!("{name} failed: {err}");
            }
            let rounds = certified_height(agent).await - started_height;
            return (report, rounds as f64 / started.elapsed().as_secs_f64());
        }
        info!(logger, "{name}: {} MB so far", report.bytes / MB);
        assert!(Instant::now() < deadline, "{name} did not finish in time");
    }
}

/// The latest height the node certified, which goes up by one a round.
async fn certified_height(agent: &Agent) -> u64 {
    let status = agent
        .status()
        .await
        .unwrap_or_else(|err| panic!("could not get the node's status: {err}"));
    match status
        .values
        .get("certified_height")
        .map(|value| value.as_ref())
    {
        Some(Value::Integer(height)) => *height as u64,
        value => panic!("unexpected certified height {value:?}"),
    }
}

/// Logs how fast a transfer went, in seconds and in rounds at `rate` rounds a
/// second.
fn log_transfer(logger: &Logger, name: &str, report: &Report, rate: f64) {
    let seconds = report.elapsed_ns as f64 / 1e9;
    let rounds = seconds * rate;
    info!(
        logger,
        "{name}: {seconds:.1} s, {:.2} MB/s; {rounds:.0} rounds at {rate:.2} a second, {:.2} MB per round; {} reads ({} with data), {} writes; first byte after {:.1} s",
        report.bytes as f64 / MB as f64 / seconds,
        report.bytes as f64 / MB as f64 / rounds,
        report.reads,
        report.reads_with_data,
        report.writes,
        report.first_byte_ns.unwrap_or(0) as f64 / 1e9,
    );
}
