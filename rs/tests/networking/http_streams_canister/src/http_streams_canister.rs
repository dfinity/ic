//! A canister that drives HTTP streams on its own, for system tests. It
//! downloads a test pattern and checks it as it arrives, uploads the pattern,
//! and plays ping-pong with a server that echoes the request body, recording
//! how long each run takes.
//!
//! A run starts with an update call and goes on in the background; the `report`
//! query tells how far it got.

use candid::{CandidType, Deserialize, Principal};
use futures::future::try_join_all;
use ic_cdk::api::time;
use ic_cdk::call::Call;
use ic_cdk::futures::spawn_017_compat;
use ic_cdk::{query, update};
use ic_management_canister_types_private::{
    BoundedHttpHeaders, HttpMethod, HttpStreamArgs, HttpStreamInfo, HttpStreamOpenArgs,
    HttpStreamOpenResult, HttpStreamReadArgs, HttpStreamReadResult, HttpStreamStatus,
    HttpStreamWriteArgs,
};
use std::cell::{Cell, RefCell};
use std::future::Future;

/// The most body bytes a write carries, below the 2 MiB a call can carry.
const MAX_WRITE_BYTES: u64 = 2_000_000;
/// The budget each stream gets. What it does not use comes back when it is
/// closed.
const STREAM_CYCLES: u128 = 10_000_000_000_000;

/// Byte `i` of the test pattern. It has no short period, so a lost, repeated or
/// reordered piece shows.
pub fn pattern_byte(i: u64) -> u8 {
    (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
}

/// What the last run did so far.
#[derive(CandidType, Deserialize, Clone, Debug, Default)]
pub struct Report {
    pub done: bool,
    pub error: Option<String>,
    /// The body bytes downloaded, or written for an upload.
    pub bytes: u64,
    /// The offset of the first downloaded byte that differs from the pattern.
    pub first_mismatch: Option<u64>,
    /// The response body of an upload or of a ping-pong.
    pub response: Vec<u8>,
    pub reads: u64,
    pub reads_with_data: u64,
    pub writes: u64,
    /// The time from the start to the first response body byte, in
    /// nanoseconds.
    pub first_byte_ns: Option<u64>,
    /// The time from the start to the end, in nanoseconds.
    pub elapsed_ns: u64,
    /// For a ping-pong, the time from each write to the read that returned its
    /// echo, in nanoseconds.
    pub round_trip_ns: Vec<u64>,
}

thread_local! {
    /// When the current run started.
    static STARTED: Cell<u64> = const { Cell::new(0) };
    static REPORT: RefCell<Report> = RefCell::new(Report::default());
}

#[query]
fn report() -> Report {
    REPORT.with_borrow(Clone::clone)
}

/// Downloads `url` through a stream with an inbox of `inbox` bytes, checking
/// the body against the test pattern.
#[update]
fn start_download(url: String, inbox: u64) {
    start(download(url, inbox));
}

/// Uploads `size` bytes of the test pattern to `url` through a stream with an
/// outbox of `outbox` bytes.
#[update]
fn start_upload(url: String, size: u64, outbox: u64) {
    start(upload(url, size, outbox));
}

/// Writes `round_trips` lines to `url`, one at a time, each once the previous
/// one came back.
#[update]
fn start_ping_pong(url: String, round_trips: u32) {
    start(ping_pong(url, round_trips));
}

/// Runs `run` in the background with a fresh report.
fn start(run: impl Future<Output = Result<(), String>> + 'static) {
    REPORT.set(Report::default());
    STARTED.set(time());
    spawn_017_compat(async move {
        let result = run.await;
        update_report(|report| {
            report.error = result.err();
            report.elapsed_ns = time() - STARTED.get();
            report.done = true;
        });
    });
}

fn update_report(change: impl FnOnce(&mut Report)) {
    REPORT.with_borrow_mut(change);
}

async fn download(url: String, inbox: u64) -> Result<(), String> {
    let stream = open(HttpStreamOpenArgs {
        inbox_capacity: Some(inbox),
        ..open_args(url, HttpMethod::GET, true)
    })
    .await?;
    let mut received = 0;
    loop {
        let read = read(stream, received, None).await?;
        if read.offset != received {
            return Err(format!("read at {} instead of {received}", read.offset));
        }
        if !read.data.is_empty() {
            let mismatch = read
                .data
                .iter()
                .zip(received..)
                .find(|(byte, i)| **byte != pattern_byte(*i))
                .map(|(_, i)| i);
            received += read.data.len() as u64;
            let since_start = time() - STARTED.get();
            update_report(|report| {
                report.bytes = received;
                report.reads_with_data += 1;
                report.first_byte_ns.get_or_insert(since_start);
                report.first_mismatch = report.first_mismatch.or(mismatch);
            });
        }
        if read.info.status == HttpStreamStatus::Ended && received == read.info.received {
            break;
        }
    }
    close(stream).await
}

async fn upload(url: String, size: u64, outbox: u64) -> Result<(), String> {
    let stream = open(HttpStreamOpenArgs {
        outbox_capacity: Some(outbox),
        ..open_args(url, HttpMethod::POST, false)
    })
    .await?;
    let mut written = 0;
    let mut room = outbox;
    while written < size {
        if room == 0 {
            room = read(stream, 0, Some(0)).await?.info.outbox_free;
            continue;
        }
        // Fills the room there is with writes that are all in flight at once.
        // Calls arrive in the order they are made, so each write finds the
        // bytes before it written.
        let end = size.min(written + room);
        let writes = (written..end)
            .step_by(MAX_WRITE_BYTES as usize)
            .map(|from| {
                let to = end.min(from + MAX_WRITE_BYTES);
                write(
                    stream,
                    from,
                    (from..to).map(pattern_byte).collect(),
                    to == size,
                )
            });
        let infos = try_join_all(writes).await?;
        written = end;
        room = infos.last().map_or(0, |info| info.outbox_free);
        update_report(|report| report.bytes = written);
    }
    if size == 0 {
        write(stream, 0, vec![], true).await?;
    }
    let response = read_to_end(stream, vec![]).await?;
    update_report(|report| report.response = response);
    close(stream).await
}

async fn ping_pong(url: String, round_trips: u32) -> Result<(), String> {
    let stream = open(open_args(url, HttpMethod::POST, false)).await?;
    let mut written = 0;
    let mut echo = vec![];
    for i in 0..round_trips {
        let ping = format!("ping {i}\n").into_bytes();
        let started_ns = time();
        let length = ping.len() as u64;
        write(stream, written, ping, false).await?;
        written += length;
        while (echo.len() as u64) < written {
            let read = read(stream, echo.len() as u64, None).await?;
            echo.extend(read.data);
            if read.info.status == HttpStreamStatus::Ended && (echo.len() as u64) < written {
                return Err(format!("the response ended before ping {i} came back"));
            }
        }
        update_report(|report| report.round_trip_ns.push(time() - started_ns));
    }
    write(stream, written, vec![], true).await?;
    let response = read_to_end(stream, echo).await?;
    update_report(|report| report.response = response);
    close(stream).await
}

/// The arguments to open a stream to `url` that starts with an empty body.
fn open_args(url: String, method: HttpMethod, body_complete: bool) -> HttpStreamOpenArgs {
    HttpStreamOpenArgs {
        url,
        method,
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        body_complete,
        inbox_capacity: None,
        outbox_capacity: None,
        tag: None,
    }
}

/// Reads `stream` from `response.len()` on until its response ended, and
/// returns the whole response body.
async fn read_to_end(stream: u64, mut response: Vec<u8>) -> Result<Vec<u8>, String> {
    loop {
        let read = read(stream, response.len() as u64, None).await?;
        response.extend(read.data);
        if read.info.status == HttpStreamStatus::Ended
            && response.len() as u64 == read.info.received
        {
            return Ok(response);
        }
    }
}

/// Calls `method` of the management canister with `arg` and `cycles`, and
/// returns the reply.
async fn call<A: CandidType>(method: &str, arg: A, cycles: u128) -> Result<Vec<u8>, String> {
    Call::unbounded_wait(Principal::management_canister(), method)
        .with_arg(arg)
        .with_cycles(cycles)
        .await
        .map(|response| response.into_bytes())
        .map_err(|err| format!("{method}: {err}"))
}

fn decode<R: CandidType + for<'de> Deserialize<'de>>(reply: &[u8]) -> Result<R, String> {
    candid::decode_one(reply).map_err(|err| err.to_string())
}

async fn open(args: HttpStreamOpenArgs) -> Result<u64, String> {
    let reply = call("http_stream_open", args, STREAM_CYCLES).await?;
    Ok(decode::<HttpStreamOpenResult>(&reply)?.stream)
}

/// Reads `stream` and fails if the stream failed.
async fn read(
    stream: u64,
    ack: u64,
    max_bytes: Option<u64>,
) -> Result<HttpStreamReadResult, String> {
    update_report(|report| report.reads += 1);
    let args = HttpStreamReadArgs {
        stream,
        ack,
        max_bytes,
    };
    let read: HttpStreamReadResult = decode(&call("http_stream_read", args, 0).await?)?;
    match &read.info.status {
        HttpStreamStatus::Failed(failure) => Err(format!("the stream failed: {}", failure.message)),
        _ => Ok(read),
    }
}

async fn write(
    stream: u64,
    offset: u64,
    data: Vec<u8>,
    complete: bool,
) -> Result<HttpStreamInfo, String> {
    update_report(|report| report.writes += 1);
    let args = HttpStreamWriteArgs {
        stream,
        offset,
        data,
        complete,
    };
    decode(&call("http_stream_write", args, 0).await?)
}

async fn close(stream: u64) -> Result<(), String> {
    call("http_stream_close", HttpStreamArgs { stream }, 0)
        .await
        .map(|_| ())
}

// Needed since this file is built both as a canister and as a library for `Report`.
#[allow(dead_code)]
fn main() {}
