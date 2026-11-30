//! Makes the kernel accept a confidential (SEV-SNP) guest's memory in the background.
//!
//! Such memory must be accepted before use, and the kernel accepts it lazily: unaccepted memory
//! counts as free, and the kernel accepts more only when its accepted free memory runs low, not
//! when that memory is too fragmented for an allocation, which then reclaims page cache instead.
//! Accepting all memory at boot (`accept_memory=eager`) takes so long, on one CPU, that the guest
//! boots many minutes late.
//!
//! This service claims memory in chunks and locks them in RAM, until little is left unaccepted:
//! as the accepted free memory runs out, the kernel accepts more to back each chunk. It then
//! releases all of it, now accepted, back to the kernel. Its workers run only on otherwise idle
//! CPUs, and a few suffice, as the host accepts memory at a fixed rate however many vCPUs ask.
//! It leaves a reserve unaccepted, for other processes to allocate in the meantime, and stops
//! early, releasing all of it, if
//!
//! * other processes stall on memory;
//! * it fails to claim memory, as memory is short;
//! * claimed memory doesn't get accepted, i.e. comes from memory that was already accepted; or
//! * it takes much longer than expected.
//!
//! The memory is locked, so it is never swapped out, and it belongs to this process, so the OOM
//! killer can free it all by killing this process; which, with its `OOMScoreAdjust`, it does
//! first.

mod chunk;
mod policy;
mod proc;

use anyhow::{Context, Result, anyhow};
use chunk::LockedChunk;
use clap::Parser;
use nix::errno::Errno;
use policy::{Baseline, GIB, Limits, MIB, Sample, StopReason};
use std::fmt::Display;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, ScopedJoinHandle};
use std::time::{Duration, Instant};

/// How often to check whether to stop early.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How much more memory than was accepted and free at the start may be claimed from memory that
/// was already accepted.
const OVERDRAW_SLACK: u64 = 4 * GIB;

#[derive(Parser)]
#[command(about = "Makes the kernel accept a confidential guest's memory in the background")]
struct Args {
    /// Threads that claim memory concurrently.
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(1..=64))]
    workers: u64,

    /// Memory that each worker claims at a time, in MiB.
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u64).range(1..=4096))]
    chunk_mib: u64,

    /// Memory to leave unaccepted, for other processes to allocate meanwhile, in GiB.
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u64).range(0..=1 << 20))]
    reserve_gib: u64,

    /// Stop early if tasks stall on memory more than this share of the time, in percent.
    #[arg(long, default_value_t = 10.0)]
    max_pressure_percent: f64,

    /// Stop early after this many minutes.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=24 * 60))]
    timeout_mins: u64,
}

fn main() -> Result<()> {
    run(&Args::parse())
}

fn run(args: &Args) -> Result<()> {
    let start = Instant::now();
    let meminfo = proc::read_meminfo()?;
    let Some(unaccepted) = meminfo.unaccepted else {
        log("the kernel reports no unaccepted memory: nothing to do");
        return Ok(());
    };
    let chunk_size = args.chunk_mib * MIB;
    let limits = Limits {
        // Workers stop once this much is unaccepted. Each may then still be claiming one chunk, so
        // the reserve stays unaccepted even if all those chunks get newly accepted memory.
        floor: args.reserve_gib * GIB + args.workers * chunk_size,
        overdraw_slack: OVERDRAW_SLACK,
        max_pressure_percent: args.max_pressure_percent,
        timeout: Duration::from_secs(args.timeout_mins * 60),
    };
    if unaccepted <= limits.floor {
        log(format!(
            "{} unaccepted, no more than the {} to leave: nothing to do",
            gib(unaccepted),
            gib(limits.floor)
        ));
        return Ok(());
    }
    let baseline = Baseline {
        unaccepted,
        accepted_free: meminfo.accepted_free(),
    };
    log(format!(
        "{} unaccepted, {} accepted and free; claiming memory from {} workers until {} is left \
         unaccepted",
        gib(baseline.unaccepted),
        gib(baseline.accepted_free),
        args.workers,
        gib(limits.floor)
    ));

    let claim = Claim {
        chunk_size: NonZeroUsize::new(chunk_size as usize).context("zero chunk size")?,
        floor: limits.floor,
        stop: AtomicBool::new(false),
        chunks: Mutex::new(Vec::new()),
        claimed: AtomicU64::new(0),
    };
    let result = thread::scope(|scope| {
        let claim = &claim;
        let workers: Vec<_> = (0..args.workers)
            .map(|id| scope.spawn(move || claim.work(id)))
            .collect();

        // Unless it stopped early, the workers have finished.
        let supervised = supervise(claim, &limits, &baseline, start, &workers);
        if !matches!(supervised, Ok(None)) {
            claim.stop_and_release();
        }

        let mut result = supervised.map(|_| ());
        for worker in workers {
            let worker_result = worker
                .join()
                .map_err(|_| anyhow!("a worker panicked"))
                .and_then(|result| result);
            result = result.and(worker_result);
        }
        result
    });

    claim.release();
    let left = proc::read_meminfo()?.unaccepted.unwrap_or(0);
    log(format!(
        "claimed {} in {:.0} s; {} was accepted meanwhile, {} is left unaccepted",
        gib(claim.claimed.load(Ordering::Relaxed)),
        start.elapsed().as_secs_f64(),
        gib(baseline.unaccepted.saturating_sub(left)),
        gib(left)
    ));
    result
}

/// Memory being claimed by the workers.
struct Claim {
    chunk_size: NonZeroUsize,
    floor: u64,
    stop: AtomicBool,
    chunks: Mutex<Vec<LockedChunk>>,
    /// The total size of `chunks`, and of the chunks released early.
    claimed: AtomicU64,
}

impl Claim {
    /// Claims chunks until there is little left unaccepted, or the supervisor stops it.
    fn work(&self, id: u64) -> Result<()> {
        if let Err(err) = run_only_when_idle() {
            log(format!(
                "worker {id}: failed to switch to the idle scheduling policy, running at the \
                 service's niceness instead: {err}"
            ));
        }
        let result = self.claim_chunks(id);
        if result.is_err() {
            self.stop_and_release();
        }
        result
    }

    fn claim_chunks(&self, id: u64) -> Result<()> {
        while !self.stop.load(Ordering::Relaxed) {
            if proc::read_meminfo()?.unaccepted.unwrap_or(0) <= self.floor {
                return Ok(());
            }
            let chunk = match LockedChunk::new(self.chunk_size, &self.stop) {
                Ok(Some(chunk)) => chunk,
                Ok(None) => return Ok(()),
                Err(err @ (Errno::ENOMEM | Errno::EAGAIN)) => {
                    // Memory is short, so the other workers must not claim more of it.
                    log(format!(
                        "worker {id}: stopping early and releasing all claimed memory: failed to \
                         claim memory: {err}"
                    ));
                    self.stop_and_release();
                    return Ok(());
                }
                Err(err) => return Err(err).context("failed to claim memory"),
            };
            let mut chunks = self.chunks.lock().unwrap();
            // Checked under the lock, so that `release` can't miss the chunk.
            if self.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            chunks.push(chunk);
            // Pairs with the supervisor's load, which then sees memory accepted for this chunk.
            self.claimed
                .fetch_add(self.chunk_size.get() as u64, Ordering::Release);
        }
        Ok(())
    }

    /// Releases all claimed chunks.
    fn release(&self) {
        let chunks = std::mem::take(&mut *self.chunks.lock().unwrap());
        drop(chunks);
    }

    /// Stops all workers, which then release the chunks they are claiming, and releases all claimed
    /// chunks right away.
    fn stop_and_release(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.release();
    }
}

/// Checks every `POLL_INTERVAL` whether to stop early, until the workers finish. Returns why it
/// stopped early, if it did.
fn supervise(
    claim: &Claim,
    limits: &Limits,
    baseline: &Baseline,
    start: Instant,
    workers: &[ScopedJoinHandle<Result<()>>],
) -> Result<Option<StopReason>> {
    let mut pressure = match proc::read_memory_stall_us() {
        Ok(stall_us) => Some((stall_us, Instant::now())),
        Err(err) => {
            log(format!("not checking memory pressure: {err:#}"));
            None
        }
    };
    loop {
        thread::sleep(POLL_INTERVAL);
        if workers.iter().all(|worker| worker.is_finished()) {
            return Ok(None);
        }

        let pressure_percent = match &mut pressure {
            Some((last_stall_us, last_read)) => {
                let stall_us = proc::read_memory_stall_us()?;
                let now = Instant::now();
                let percent = policy::pressure_percent(
                    stall_us.saturating_sub(*last_stall_us),
                    now - *last_read,
                );
                (*last_stall_us, *last_read) = (stall_us, now);
                Some(percent)
            }
            None => None,
        };
        // Read before `/proc/meminfo`, which then shows the acceptance of every chunk counted, so
        // that chunks claimed in between can only lower the overdraw, not raise it.
        let claimed = claim.claimed.load(Ordering::Acquire);
        let sample = Sample {
            unaccepted: proc::read_meminfo()?.unaccepted.unwrap_or(0),
            pressure_percent,
            claimed,
            elapsed: start.elapsed(),
        };
        if let Some(reason) = policy::check(limits, baseline, &sample) {
            log(format!(
                "stopping early and releasing all claimed memory: {reason}"
            ));
            return Ok(Some(reason));
        }
    }
}

/// Moves the calling thread to the idle scheduling policy, so that it runs only on CPUs that
/// nothing else needs.
#[cfg(target_os = "linux")]
fn run_only_when_idle() -> std::io::Result<()> {
    let param = libc::sched_param { sched_priority: 0 };
    // SAFETY: `param` is a valid `sched_param`, and PID 0 is the calling thread.
    if unsafe { libc::sched_setscheduler(0, libc::SCHED_IDLE, &param) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn run_only_when_idle() -> std::io::Result<()> {
    Ok(())
}

/// Logs to the journal and the console, with the time since boot.
fn log(message: impl Display) {
    match proc::uptime_secs() {
        Some(uptime) => println!("accept-memory: {uptime:.1} s after boot: {message}"),
        None => println!("accept-memory: {message}"),
    }
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / GIB as f64)
}
