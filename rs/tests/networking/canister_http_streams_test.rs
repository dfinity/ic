/* tag::catalog[]
Title:: HTTP streams

Goal:: Show that a canister reads a streamed response while it is still arriving, and that it can
send a request body in pieces.

Runbook::
1. Set up an IC with an application subnet that has HTTP outcalls, and httpbin on a universal VM.
2. Install the universal canister on the application subnet.
3. Open a GET stream to an endpoint that sends 20 lines, one a second, and read it until it ends.
4. Open a POST stream to an endpoint that echoes the request body, write the body in three
   pieces, and read the response.

Success::
1. Reads return lines while the response is still arriving, and all 20 lines arrive in order.
2. The echoed body is the one written in pieces.

end::catalog[] */

use anyhow::Result;
use canister_http::{
    UNIVERSAL_VM_NAME, await_nodes_healthy, get_node_snapshots, get_universal_vm_address,
    start_httpbin_on_uvm,
};
use ic_management_canister_types_private::{
    BoundedHttpHeaders, HttpMethod, HttpStreamArgs, HttpStreamHead, HttpStreamOpenArgs,
    HttpStreamOpenResult, HttpStreamReadArgs, HttpStreamReadResult, HttpStreamStatus,
    HttpStreamWriteArgs, IC_00, Method, Payload,
};
use ic_registry_subnet_features::SubnetFeatures;
use ic_registry_subnet_type::SubnetType;
use ic_system_test_driver::driver::group::SystemTestGroup;
use ic_system_test_driver::driver::ic::{InternetComputer, Subnet};
use ic_system_test_driver::driver::test_env::TestEnv;
use ic_system_test_driver::driver::test_env_api::{HasPublicApiUrl, get_dependency_path_from_env};
use ic_system_test_driver::driver::universal_vm::UniversalVm;
use ic_system_test_driver::systest;
use ic_system_test_driver::util::{UniversalCanister, block_on};
use ic_types_cycles::Cycles;
use ic_universal_canister::{call_args, wasm};
use slog::{Logger, info};
use std::time::{Duration, Instant};

const T: u128 = 1_000_000_000_000;
/// The lines the streamed response has; the server sends one a second.
const LINES: usize = 20;

fn main() -> Result<()> {
    SystemTestGroup::new()
        .with_setup(setup)
        .add_test(systest!(test))
        .execute_from_args()?;
    Ok(())
}

/// A system subnet, an application subnet with HTTP outcalls, and httpbin on a
/// universal VM.
fn setup(env: TestEnv) {
    std::thread::scope(|s| {
        s.spawn(|| {
            let with_outcalls = SubnetFeatures {
                http_requests: true,
                ..SubnetFeatures::default()
            };
            InternetComputer::new()
                .add_subnet(Subnet::new(SubnetType::System).add_nodes(1))
                .add_subnet(
                    Subnet::new(SubnetType::Application)
                        .with_features(with_outcalls)
                        .add_nodes(4),
                )
                .setup_and_start(&env)
                .expect("failed to set up the IC under test");
            await_nodes_healthy(&env);
        });
        s.spawn(|| {
            UniversalVm::new(UNIVERSAL_VM_NAME.to_string())
                .with_config_img(get_dependency_path_from_env("HTTP_UVM_CONFIG_IMAGE_PATH"))
                .enable_ipv4()
                .start(&env)
                .expect("failed to set up the universal VM");
        });
    });
    start_httpbin_on_uvm(&env);
}

fn test(env: TestEnv) {
    let logger = env.logger();
    let node = get_node_snapshots(&env)
        .next()
        .expect("there is no application node");
    let url = format!("https://[{}]", get_universal_vm_address(&env));
    block_on(async {
        let agent = node.build_default_agent_async().await;
        let canister = UniversalCanister::new_with_cycles_with_retries(
            &agent,
            node.effective_canister_id(),
            100 * T,
            &logger,
        )
        .await;

        info!(
            logger,
            "Streaming a response that takes {LINES} seconds ..."
        );
        let stream = open(&canister, open_args(format!("{url}/drip/{LINES}/1000"))).await;
        let response = read_to_end(&logger, &canister, stream).await;
        assert_eq!(response.head.status, 200);
        let expected: String = (0..LINES).map(|i| format!("line {i}\n")).collect();
        assert_eq!(String::from_utf8(response.body).unwrap(), expected);
        assert!(
            response.reads_while_open >= 2,
            "only {} reads returned lines before the response ended",
            response.reads_while_open
        );
        close(&canister, stream).await;

        info!(logger, "Streaming a request body ...");
        let stream = open(
            &canister,
            HttpStreamOpenArgs {
                method: HttpMethod::POST,
                body_complete: false,
                ..open_args(format!("{url}/post"))
            },
        )
        .await;
        let pieces: [&[u8]; 3] = [b"hello ", b"streaming ", b"world"];
        let mut offset = 0;
        for (i, piece) in pieces.iter().enumerate() {
            write(&canister, stream, offset, piece, i + 1 == pieces.len()).await;
            offset += piece.len() as u64;
        }
        let response = read_to_end(&logger, &canister, stream).await;
        assert_eq!(response.head.status, 200);
        let echo: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(echo["data"], "hello streaming world");
        close(&canister, stream).await;
    });
}

/// A GET stream to `url` with a complete, empty body.
fn open_args(url: String) -> HttpStreamOpenArgs {
    HttpStreamOpenArgs {
        url,
        method: HttpMethod::GET,
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        body_complete: true,
        inbox_capacity: None,
        outbox_capacity: None,
        tag: None,
    }
}

/// Calls `method` of the management canister from `canister`, attaching
/// `cycles`, and returns the reply.
async fn call(
    canister: &UniversalCanister<'_>,
    method: Method,
    args: Vec<u8>,
    cycles: u128,
) -> Vec<u8> {
    canister
        .update(
            wasm().call_with_cycles(
                IC_00,
                method,
                call_args()
                    .other_side(args)
                    .on_reply(wasm().message_payload().append_and_reply())
                    .on_reject(wasm().reject_message().reject()),
                Cycles::new(cycles),
            ),
        )
        .await
        .unwrap_or_else(|err| panic!("{method} failed: {err}"))
}

/// Opens a stream and returns its id. The cycles beyond what the stream uses
/// come back when it is closed.
async fn open(canister: &UniversalCanister<'_>, args: HttpStreamOpenArgs) -> u64 {
    let reply = call(canister, Method::HttpStreamOpen, args.encode(), T).await;
    HttpStreamOpenResult::decode(&reply).unwrap().stream
}

async fn write(
    canister: &UniversalCanister<'_>,
    stream: u64,
    offset: u64,
    data: &[u8],
    complete: bool,
) {
    let args = HttpStreamWriteArgs {
        stream,
        offset,
        data: data.to_vec(),
        complete,
    };
    call(canister, Method::HttpStreamWrite, args.encode(), 0).await;
}

async fn close(canister: &UniversalCanister<'_>, stream: u64) {
    call(
        canister,
        Method::HttpStreamClose,
        HttpStreamArgs { stream }.encode(),
        0,
    )
    .await;
}

struct Response {
    head: HttpStreamHead,
    body: Vec<u8>,
    /// The reads that returned body bytes while the response was still
    /// arriving.
    reads_while_open: usize,
}

/// Reads `stream` until its response has ended and all of it was read.
async fn read_to_end(logger: &Logger, canister: &UniversalCanister<'_>, stream: u64) -> Response {
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut head = None;
    let mut body = vec![];
    let mut reads_while_open = 0;
    loop {
        let args = HttpStreamReadArgs {
            stream,
            ack: body.len() as u64,
            max_bytes: None,
        };
        let reply = call(canister, Method::HttpStreamRead, args.encode(), 0).await;
        let read = HttpStreamReadResult::decode(&reply).unwrap();
        info!(
            logger,
            "Read {} bytes at offset {}, the stream is {:?}",
            read.data.len(),
            read.offset,
            read.info.status
        );
        assert_eq!(read.offset, body.len() as u64);
        head = read.head.or(head);
        body.extend_from_slice(&read.data);
        match read.info.status {
            HttpStreamStatus::Ended if body.len() as u64 == read.info.received => break,
            HttpStreamStatus::Failed(failure) => panic!("stream {stream} failed: {failure:?}"),
            HttpStreamStatus::Open if !read.data.is_empty() => reads_while_open += 1,
            _ => {}
        }
        assert!(
            Instant::now() < deadline,
            "stream {stream} did not end in time"
        );
        if read.data.is_empty() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    Response {
        head: head.expect("the stream has no response head"),
        body,
        reads_while_open,
    }
}
