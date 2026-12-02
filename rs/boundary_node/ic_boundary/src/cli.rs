use anyhow::bail;
use candid::Principal;
use clap::{ArgGroup, Args, Parser};
use ic_bn_lib::{
    http::{
        client::cli::HttpClientCli,
        server::cli::HttpServerCli,
        shed::{ShedShardedCli, ShedSystemCli},
    },
    parse_size, parse_size_usize,
    tls::acme::AcmeUrl,
};
use ic_config::crypto::CryptoConfig;
use ic_types::CanisterId;
use jiff::{SpanRelativeTo, fmt::friendly::SpanParser};
use std::time::Duration;
use std::{net::SocketAddr, path::PathBuf};

use crate::{
    core::{AUTHOR_NAME, SERVICE_NAME},
    http::RequestType,
};

#[derive(Parser)]
#[clap(name = SERVICE_NAME)]
#[clap(author = AUTHOR_NAME)]
pub struct Cli {
    #[command(flatten, next_help_heading = "Listen")]
    pub listen: Listen,

    #[command(flatten, next_help_heading = "Network")]
    pub network: Network,

    #[command(flatten, next_help_heading = "HTTP Server")]
    pub http_server: HttpServerCli,

    #[command(flatten, next_help_heading = "HTTP Client")]
    pub http_client: HttpClientCli,

    #[command(flatten, next_help_heading = "TLS settings")]
    pub tls: Tls,

    #[command(flatten, next_help_heading = "Registry")]
    pub registry: Registry,

    #[command(flatten, next_help_heading = "Health")]
    pub health: Health,

    #[command(flatten, next_help_heading = "Observability")]
    pub obs: Observability,

    #[command(flatten, next_help_heading = "Rate Limiting")]
    pub rate_limiting: RateLimiting,

    #[command(flatten, next_help_heading = "Caching")]
    pub cache: Cache,

    #[command(flatten, next_help_heading = "Subnet Read State Caching")]
    pub subnet_read_state_cache: SubnetReadStateCache,

    #[command(flatten, next_help_heading = "Retries")]
    pub retry: Retry,

    #[command(flatten, next_help_heading = "Load")]
    pub load: Load,

    #[command(flatten, next_help_heading = "Shedding System")]
    pub shed_system: ShedSystemCli,

    #[command(flatten, next_help_heading = "Shedding Latency")]
    pub shed_latency: ShedShardedCli<RequestType>,

    #[command(flatten, next_help_heading = "Firewall Bouncer")]
    pub bouncer: Bouncer,

    #[command(flatten, next_help_heading = "Misc")]
    pub misc: Misc,
}

#[derive(Args)]
#[clap(group(ArgGroup::new("registry").required(true)))]
pub struct Registry {
    /// The registry local store path to be populated
    #[clap(env, long, group = "registry")]
    pub registry_local_store_path: Option<PathBuf>,

    /// Instead of using the registry - use the specified replica nodes.
    /// This disables the registry client, registry replicator and health checking.
    /// To be used mostly for testing.
    #[clap(env, long, group = "registry")]
    pub registry_stub_replica: Vec<SocketAddr>,

    /// Minimum snapshot version age to be useful for the initial publishing
    #[clap(env, long, default_value = "10s", value_parser = parse_duration)]
    pub registry_min_version_age: Duration,
}

#[derive(Args)]
pub struct Load {
    /// Max number of in-flight requests that can be served in parallel.
    /// If this is exceeded - new requests would be throttled.
    #[clap(env, long)]
    pub load_max_concurrency: Option<usize>,
}

#[derive(Args)]
#[clap(group(ArgGroup::new("listen").required(true).multiple(true)))]
pub struct Listen {
    /// Port to listen on for HTTP (listens on IPv6 wildcard "::")
    #[clap(env, long, group = "listen")]
    pub listen_http_port: Option<u16>,

    /// Port to listen for HTTPS (listens on IPv6 wildcard "::")
    #[clap(env, long, group = "listen")]
    pub listen_https_port: Option<u16>,

    /// Unix socket to listen on for HTTP
    #[clap(env, long, group = "listen")]
    pub listen_http_unix_socket: Option<PathBuf>,

    /// Port on 127.0.0.1 to listen on for loopback usage.
    /// Only needed if a rate-limiting canister or anonymization salt canister is used,
    /// to avoid self-blocking.
    /// Change if the default one is occupied for whatever reason.
    #[clap(env, long, default_value = "31337")]
    pub listen_http_port_loopback: u16,
}

#[derive(Args)]
pub struct Network {
    /// Disable HTTP2 support for outgoing connections (to replicas)
    #[clap(env, long)]
    pub network_disable_http2_client: bool,

    /// Number of HTTP clients to create to spread the load over.
    /// In case of HTTP/2 only one connection per target host is established,
    /// which makes it unusable when all streams are exhausted.
    #[clap(env, long, default_value = "1", value_parser = clap::value_parser!(u16).range(1..))]
    pub network_http_client_count: u16,
}

#[derive(Args)]
pub struct Health {
    /// How frequently to run health checks
    #[clap(env, long, default_value = "1s", value_parser = parse_duration)]
    pub health_check_interval: Duration,

    /// How frequently to recalculate healthy nodes set (per-subnet) e.g. based on height lagging
    #[clap(env, long, default_value = "5s", value_parser = parse_duration)]
    pub health_update_interval: Duration,

    /// Timeout for the health check request.
    /// This includes connection phase and the actual HTTP request.
    /// Should be longer than HTTP client connect timeout.
    #[clap(env, long, default_value = "4s", value_parser = parse_duration)]
    pub health_check_timeout: Duration,

    /// How frequently to fetch the certified membership set (per-subnet) from the subnet's state tree.
    /// This runs in a background task independent of the health update cycle.
    #[clap(env, long, default_value = "10s", value_parser = parse_duration)]
    pub health_membership_fetch_interval: Duration,

    /// Maximum block height lag for a replica to be included in the routing table
    #[clap(env, long, default_value = "50")]
    pub health_max_height_lag: u64,

    /// Fraction of nodes that should be healthy in the subnet to consider that subnet healthy
    #[clap(env, long, default_value = "0.6666")]
    pub health_nodes_per_subnet_alive_threshold: f64,

    /// Fraction of subnets that should be healthy to consider our node healthy
    #[clap(env, long, default_value = "0.51")]
    pub health_subnets_alive_threshold: f64,
}

#[derive(Args)]
pub struct Tls {
    /// Hostname to request TLS certificate for
    #[clap(env, long)]
    pub tls_hostname: Option<String>,

    /// Path to the ACME credentials folder, needs to be writeable - it stores the account info & issued certificate.
    /// This enables the ACME client.
    /// On the first start the account will be created.
    #[clap(env, long)]
    pub tls_acme_credentials_path: Option<PathBuf>,

    /// ACME URL to use. Can be "le_stag", "le_prod" or an actual URL.
    #[clap(env, long, default_value = "le_prod")]
    pub tls_acme_url: AcmeUrl,

    /// Don't check ACME server TLS certificates.
    /// To be used only in tests.
    #[clap(env, long)]
    pub tls_acme_disable_tls_cert_verification: bool,

    /// The path to the TLS certificate in PEM format.
    /// This is required if the ACME client is not used.
    #[clap(env, long)]
    pub tls_cert_path: Option<PathBuf>,

    /// The path to the TLS private key in PEM format.
    /// This is required if the ACME client is not used.
    #[clap(env, long)]
    pub tls_pkey_path: Option<PathBuf>,
}

#[derive(Args)]
pub struct Observability {
    /// The socket used to export metrics.
    #[clap(env, long, default_value = "127.0.0.1:9090")]
    pub obs_metrics_addr: SocketAddr,

    /// Maximum logging level
    #[clap(env, long, default_value = "info")]
    pub obs_max_logging_level: tracing::Level,

    /// Disable per-request logging and metrics recording
    #[clap(env, long)]
    pub obs_disable_request_logging: bool,

    /// Log only failed (non-2xx status code or other problems) requests
    #[clap(env, long)]
    pub obs_log_failed_requests_only: bool,

    /// Enables logging to stdout
    #[clap(env, long)]
    pub obs_log_stdout: bool,

    /// Enables logging to Journald
    #[clap(env, long)]
    pub obs_log_journald: bool,

    /// Enables Websocket endpoint to subscribe to logs
    #[clap(env, long)]
    pub obs_log_websocket: bool,

    /// Websocket broker buffer size (per-topic)
    #[clap(env, long, default_value = "1000")]
    pub obs_log_websocket_buffer: usize,

    /// Websocket broker topic idle timeout, after which the topic is removed.
    #[clap(env, long, default_value = "10m", value_parser = parse_duration)]
    pub obs_log_websocket_idle_timeout: Duration,

    /// Websocket broker max topics
    #[clap(env, long, default_value = "100000")]
    pub obs_log_websocket_max_topics: u64,

    /// Websocket broker max subscribers (per-Topic total)
    #[clap(env, long, default_value = "1000")]
    pub obs_log_websocket_max_subscribers_per_topic: usize,

    /// Websocket max subscribers (per-Topic per-IP), 2^16 max
    #[clap(env, long, default_value = "5")]
    pub obs_log_websocket_max_subscribers_per_topic_per_ip: u16,

    /// Enables logging to /dev/null (to benchmark logging)
    #[clap(env, long)]
    pub obs_log_null: bool,

    /// Log Anonymization Canister ID
    #[clap(env, long)]
    pub obs_log_anonymization_canister_id: Option<Principal>,

    /// How frequently to poll the canister for the anonymization salt
    #[clap(env, long, default_value = "60s", value_parser = parse_duration)]
    pub obs_log_anonymization_poll_interval: Duration,
}

#[derive(Args)]
pub struct RateLimiting {
    /// Allowed number of update calls per second per subnet per boundary node.
    #[clap(env, long, value_parser = clap::value_parser!(u32).range(1..))]
    pub rate_limit_per_second_per_subnet: Option<u32>,

    /// Allowed number of update calls per second per ip per boundary node.
    #[clap(env, long, value_parser = clap::value_parser!(u32).range(1..))]
    pub rate_limit_per_second_per_ip: Option<u32>,

    /// Path to a generic rate-limiter rules, if the file does not exist - no rules are applied.
    /// File is re-read periodically (see below) and new rules are applied if the changes are detected.
    ///
    /// Expecting YAML list with objects that have at least one of
    /// (canister_id, subnet_id, sender_id, methods_regex, request_types, limit) fields.
    ///
    /// Example:
    /// - canister_id: aaaaa-aa
    ///   methods_regex: ^(foo|bar)$
    ///   request_types: [query]
    ///   limit: 60/1s
    ///
    /// - subnet_id: aaaaaa-aa
    ///   canister_id: aaaaa-aa
    ///   methods_regex: ^baz$
    ///   limit: block
    ///
    /// - sender_id: 2vxsx-fae
    ///   limit: block
    #[clap(env, long)]
    pub rate_limit_generic_file: Option<PathBuf>,

    /// ID of the rate-limiting canister where to obtain the rules.
    /// If specified together with the file above - file takes precedence.
    #[clap(env, long)]
    pub rate_limit_generic_canister_id: Option<CanisterId>,

    /// How frequently to poll for rules (from file or canister)
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub rate_limit_generic_poll_interval: Duration,

    /// Time-to-idle for rules that have the `ip_group_prefix`.
    /// If no requests are coming for the given shard - it will be removed.
    #[clap(env, long, default_value = "1h", value_parser = parse_duration)]
    pub rate_limit_generic_tti: Duration,

    /// Maximum number of shards that we store (per rule)
    #[clap(env, long, default_value = "30000")]
    pub rate_limit_generic_max_shards: u64,

    /// Whether to use the number of API BNs from the registry to scale the rate limit rules.
    /// E.g. if a ratelimit action is set to "500/1h" and the number of API BNs is 5 then the
    /// rule would be adjusted to "100/1h" so that the total ratelimit of all API BNs would be "500/1h".
    /// Important: if after the divison the numerator would be less than 1 then it would be rounded to 1.
    #[clap(env, long)]
    pub rate_limit_generic_autoscale: bool,
}

#[derive(Args)]
pub struct Cache {
    /// Maximum size of in-memory cache in bytes.
    /// Specify a size to enable caching.
    #[clap(env, long, value_parser = parse_size)]
    pub cache_size: Option<u64>,

    /// Maximum size of a single response item in bytes.
    /// Responses larger than this will not be cached.
    #[clap(env, long, default_value = "10MB", value_parser = parse_size_usize)]
    pub cache_max_item_size: usize,

    /// Time-to-live for cache entries
    #[clap(env, long, default_value = "1s", value_parser = parse_duration)]
    pub cache_ttl: Duration,
}

#[derive(Args)]
pub struct SubnetReadStateCache {
    /// Disable subnet read_state caching
    #[clap(env, long)]
    pub subnet_read_state_cache_disable: bool,

    /// TTL for cached subnet read_state responses
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub subnet_read_state_cache_ttl: Duration,

    /// Maximum size of the subnet read_state cache in bytes
    #[clap(env, long, default_value = "10MB", value_parser = parse_size)]
    pub subnet_read_state_cache_size: u64,

    /// Maximum size of a single cached response body in bytes.
    /// Responses larger than this will not be cached.
    #[clap(env, long, default_value = "1MB", value_parser = parse_size_usize)]
    pub subnet_read_state_cache_max_item_size: usize,

    /// Timeout for buffering the response body before caching
    #[clap(env, long, default_value = "10s", value_parser = parse_duration)]
    pub subnet_read_state_cache_body_timeout: Duration,
}

#[derive(Args)]
pub struct Retry {
    /// How many times to retry a failed request.
    /// Should be in range [0..10], value of 0 disables the retries.
    /// If there are less healthy nodes in the subnet
    /// then retry count will be capped by their count.
    #[clap(env, long, default_value = "2", value_parser = clap::value_parser!(u8).range(0..11))]
    pub retry_count: u8,

    /// Whether to retry update calls
    #[clap(env, long)]
    pub retry_update_call: bool,

    /// Whether to use latency-based routing for /call
    #[clap(env, long)]
    pub retry_disable_latency_routing: bool,
}

#[derive(Args)]
pub struct Bouncer {
    /// Enable the firewall bouncer
    #[clap(env, long)]
    pub bouncer_enable: bool,

    /// Whether to avoid using sudo to call the `nft` executable
    #[clap(env, long)]
    pub bouncer_bypass_sudo: bool,

    /// Path to a sudo binary, defaults to /usr/bin/sudo
    #[clap(env, long, default_value = "/usr/bin/sudo")]
    pub bouncer_sudo_path: String,

    /// Path to a nft binary, defaults to /usr/sbin/nft
    #[clap(env, long, default_value = "/usr/sbin/nft")]
    pub bouncer_nft_path: String,

    /// Number of requests per second that are allowed from a single IP
    #[clap(env, long, default_value = "300", value_parser = clap::value_parser!(u32).range(1..))]
    pub bouncer_ratelimit: u32,

    /// Number of requests in a burst allowed, must be higher than --bouncer-ratelimit
    #[clap(env, long, default_value = "600", value_parser = clap::value_parser!(u32).range(1..))]
    pub bouncer_burst_size: u32,

    /// For how long to ban the IPs
    #[clap(env, long, default_value = "10m", value_parser = parse_duration)]
    pub bouncer_ban_time: Duration,

    /// Maximum number of IPs to track. This restricts memory usage to store buckets.
    /// If exceeded - old ones will be removed
    #[clap(env, long, default_value = "20000")]
    pub bouncer_max_buckets: u64,

    /// TTL of a per-IP bucket. If no requests are coming from given IP for this duration
    /// then the bucket is removed
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub bouncer_bucket_ttl: Duration,

    /// How frequently to check if updates to the firewall are needed
    #[clap(env, long, default_value = "1s", value_parser = parse_duration)]
    pub bouncer_apply_interval: Duration,

    /// NFTables table name for IPv4
    #[clap(env, long, default_value = "filter")]
    pub bouncer_v4_table: String,

    /// NFTables set name for IPv4
    #[clap(env, long, default_value = "blackhole")]
    pub bouncer_v4_set: String,

    /// NFTables table name for IPv6
    #[clap(env, long, default_value = "filter")]
    pub bouncer_v6_table: String,

    /// NFTables set name for IPv6
    #[clap(env, long, default_value = "blackhole6")]
    pub bouncer_v6_set: String,
}

#[derive(Args)]
pub struct Misc {
    /// Path to a GeoIP country database file
    #[clap(env, long)]
    pub geoip_db: Option<PathBuf>,

    /// Skip replica TLS certificate verification. DANGER: to be used only for testing
    #[clap(env, long)]
    pub skip_replica_tls_verification: bool,

    /// Configuration of the node's crypto-vault to use with the IC agent.
    /// If not specified - then the agent will use anonymous sender.
    #[clap(env, long, value_parser = parse_crypto_config)]
    pub crypto_config: Option<CryptoConfig>,
}

fn parse_crypto_config(arg: &str) -> Result<CryptoConfig, serde_json::Error> {
    serde_json::from_str(arg)
}

/// Parses a duration in jiff's "friendly" format, e.g. `30s`, `1h 30m` or `2 days`.
/// Days are 24 hours long and `0` means zero. Months and years are rejected, since their
/// lengths vary.
fn parse_duration(s: &str) -> anyhow::Result<Duration> {
    if s == "0" {
        return Ok(Duration::ZERO);
    }

    let span = SpanParser::new().parse_span(s.trim())?;
    if span.get_years() != 0 || span.get_months() != 0 {
        bail!("months and years are not supported, use days or weeks");
    }
    Ok(Duration::try_from(
        span.to_duration(SpanRelativeTo::days_are_24_hours())?,
    )?)
}

#[cfg(test)]
mod test {
    use super::*;

    /// Inputs and their parsed durations.
    const DURATIONS: &[(&str, Duration)] = &[
        ("1s", Duration::new(1, 0)),
        ("4s", Duration::new(4, 0)),
        ("5s", Duration::new(5, 0)),
        ("10s", Duration::new(10, 0)),
        ("30s", Duration::new(30, 0)),
        ("60s", Duration::new(60, 0)),
        ("10m", Duration::new(600, 0)),
        ("1h", Duration::new(3600, 0)),
        ("17nsec", Duration::new(0, 17)),
        ("17nanos", Duration::new(0, 17)),
        ("33ns", Duration::new(0, 33)),
        ("3usec", Duration::new(0, 3000)),
        ("78us", Duration::new(0, 78_000)),
        ("163µs", Duration::new(0, 163_000)),
        ("31msec", Duration::new(0, 31_000_000)),
        ("31millis", Duration::new(0, 31_000_000)),
        ("6ms", Duration::new(0, 6_000_000)),
        ("3000s", Duration::new(3000, 0)),
        ("300sec", Duration::new(300, 0)),
        ("300secs", Duration::new(300, 0)),
        ("50seconds", Duration::new(50, 0)),
        ("1second", Duration::new(1, 0)),
        ("100m", Duration::new(6000, 0)),
        ("12min", Duration::new(720, 0)),
        ("12mins", Duration::new(720, 0)),
        ("1minute", Duration::new(60, 0)),
        ("7minutes", Duration::new(420, 0)),
        ("2h", Duration::new(7200, 0)),
        ("7hr", Duration::new(25_200, 0)),
        ("7hrs", Duration::new(25_200, 0)),
        ("1hour", Duration::new(3600, 0)),
        ("24hours", Duration::new(86_400, 0)),
        ("1day", Duration::new(86_400, 0)),
        ("2days", Duration::new(172_800, 0)),
        ("365d", Duration::new(31_536_000, 0)),
        ("1week", Duration::new(604_800, 0)),
        ("7weeks", Duration::new(4_233_600, 0)),
        ("104wks", Duration::new(62_899_200, 0)),
        ("100wk", Duration::new(60_480_000, 0)),
        ("52w", Duration::new(31_449_600, 0)),
        ("4d", Duration::new(345_600, 0)),
        ("7 days", Duration::new(604_800, 0)),
        ("2 weeks", Duration::new(1_209_600, 0)),
        (" 1s", Duration::new(1, 0)),
        ("1s ", Duration::new(1, 0)),
        ("1 s", Duration::new(1, 0)),
        ("1h 30m", Duration::new(5400, 0)),
        ("1h30m", Duration::new(5400, 0)),
        ("  1h   30m  ", Duration::new(5400, 0)),
        ("1\ts", Duration::new(1, 0)),
        ("1\ns", Duration::new(1, 0)),
        ("2h 37min", Duration::new(9420, 0)),
        ("20 min 17 nsec ", Duration::new(1200, 17)),
        ("1 hour 1 second", Duration::new(3601, 0)),
        ("0", Duration::new(0, 0)),
        ("0s", Duration::new(0, 0)),
        ("0.0s", Duration::new(0, 0)),
        ("0ns", Duration::new(0, 0)),
        ("0 days", Duration::new(0, 0)),
        ("0y", Duration::new(0, 0)),
        ("0 months 1s", Duration::new(1, 0)),
        ("1.5s", Duration::new(1, 500_000_000)),
        ("0.5h", Duration::new(1800, 0)),
        ("2.5h", Duration::new(9000, 0)),
        ("4.2s", Duration::new(4, 200_000_000)),
        ("1.123456789s", Duration::new(1, 123_456_789)),
        ("1.000000000s", Duration::new(1, 0)),
        ("3.1us", Duration::new(0, 3100)),
        ("31.000001ms", Duration::new(0, 31_000_001)),
        ("12.1min", Duration::new(726, 0)),
        ("1043497w", Duration::new(631_106_985_600, 0)),
        ("7304484d", Duration::new(631_107_417_600, 0)),
        ("879100127h", Duration::new(3_164_760_457_200, 0)),
        ("42227550707m", Duration::new(2_533_653_042_420, 0)),
        ("1902545624836s", Duration::new(1_902_545_624_836, 0)),
        (
            "18446744073709ms",
            Duration::new(18_446_744_073, 709_000_000),
        ),
        (
            "18446744073709551us",
            Duration::new(18_446_744_073, 709_551_000),
        ),
        (
            "9223372036854775807ns",
            Duration::new(9_223_372_036, 854_775_807),
        ),
    ];

    #[test]
    fn test_parse_duration() {
        for (input, expected) in DURATIONS {
            assert_eq!(
                parse_duration(input).ok(),
                Some(*expected),
                "input: {input:?}"
            );
        }

        for input in [
            "",
            " ",
            "\r",
            "\0",
            "abc",
            "s",
            "1",
            "123",
            "00",
            " 0",
            "0 ",
            "10 months 1",
            "-1s",
            "1s-",
            "1~",
            "1Nå",
            "1s 1",
            "222nsec221nanosmsec7s5msec572s",
            "1H",
            "1S",
            "1Min",
            "1mo",
            "1μs",
            "10nights",
            "1sec_",
            "1 m s",
            "1.0000000002s",
            "0.000123456789s",
            "1.s",
            "1..s",
            ".1s",
            ".",
            "17.5nsec",
            "0.00000005d",
            "18446744073709551616s",
            "18446744073709551615s 1s",
            "100000000000000000000ns",
            "100000000000000000000s",
            "10000000000000000000m",
            "1000000000000000000h",
            "100000000000000000d",
            "10000000000000000w",
            "1000000000000000M",
            "10000000000000y",
            "584542046091y",
        ] {
            assert!(parse_duration(input).is_err(), "input: {input:?}");
        }
    }

    #[test]
    fn test_parse_duration_rejects_months_and_years() {
        for input in ["1mo", "2 months", "1y", "1 year", "1y 1s", "1y ago"] {
            assert_eq!(
                parse_duration(input).map_err(|err| err.to_string()),
                Err("months and years are not supported, use days or weeks".to_string()),
                "input: {input:?}"
            );
        }

        // `M` is not a unit of the friendly format.
        assert!(parse_duration("1M").is_err());

        let Err(err) = Cli::try_parse_from([
            "",
            "--listen-http-port",
            "111",
            "--registry-local-store-path",
            "/tmp",
            "--cache-ttl",
            "1y",
        ]) else {
            panic!("`--cache-ttl 1y` was accepted");
        };
        assert!(
            err.to_string().contains(
                "invalid value '1y' for '--cache-ttl <CACHE_TTL>': \
                months and years are not supported, use days or weeks"
            ),
            "error: {err}"
        );
    }

    /// Inputs that this parser and humantime, which parses the duration flags of ic-bn-lib,
    /// treat differently.
    #[test]
    fn test_parse_duration_differs_from_humantime() {
        // Inputs that humantime accepts.
        for input in [
            // Fractions of days or weeks, or on any unit but the last.
            "1.5d",
            "1.5w",
            "1.5h 30m",
            "7.120us 3ns",
            // Units out of order or repeated.
            "1s 1m",
            "1m 1m",
            // Whitespace inside a number, and non-ASCII whitespace.
            "1 0s",
            "1\u{a0}s",
            "1h\u{2003}30m",
            // More than nine fractional digits.
            "1.0000000000s",
            // Values beyond the limits of a jiff `Span`.
            "1043498w",
            "7304485d",
            "879100128h",
            "42227550708m",
            "1902545624837s",
            "9223372036854775808ns",
            // Months and years, see `test_parse_duration_rejects_months_and_years`.
            "1M",
            "1 month",
            "1y",
        ] {
            assert!(parse_duration(input).is_err(), "input: {input:?}");
        }

        // Inputs that humantime rejects.
        for (input, expected) in [
            // Commas, signs, `ago` and `HH:MM:SS`.
            ("1h, 30m", Duration::new(5400, 0)),
            ("1,5s", Duration::new(1, 500_000_000)),
            ("+1s", Duration::new(1, 0)),
            ("-0s", Duration::new(0, 0)),
            ("+0s", Duration::new(0, 0)),
            ("0s ago", Duration::new(0, 0)),
            ("-0 mins", Duration::new(0, 0)),
            ("01:30:00", Duration::new(5400, 0)),
            ("00:90:90", Duration::new(5490, 0)),
            ("1d 01:30:00", Duration::new(91_800, 0)),
            // Unit spellings.
            ("5 milliseconds", Duration::new(0, 5_000_000)),
            ("5milli", Duration::new(0, 5_000_000)),
            ("1msecs", Duration::new(0, 1_000_000)),
            ("3 micros", Duration::new(0, 3000)),
            ("1µsec", Duration::new(0, 1000)),
            ("1usecs", Duration::new(0, 1000)),
            ("2 nanoseconds", Duration::new(0, 2)),
            ("1nsecs", Duration::new(0, 1)),
            // Fractions of hours that aren't whole seconds, fractions that overflow humantime's
            // arithmetic, and fractions of a nanosecond, which are truncated.
            ("0.0001h", Duration::new(0, 360_000_000)),
            ("0.333333333m", Duration::new(19, 999_999_980)),
            ("3.0001us", Duration::new(0, 3000)),
            // Milliseconds and microseconds beyond 2^64 nanoseconds.
            (
                "18446744073710ms",
                Duration::new(18_446_744_073, 710_000_000),
            ),
            ("100000000000000ms", Duration::new(100_000_000_000, 0)),
            (
                "18446744073709552us",
                Duration::new(18_446_744_073, 709_552_000),
            ),
        ] {
            assert_eq!(
                parse_duration(input).ok(),
                Some(expected),
                "input: {input:?}"
            );
        }
    }

    #[test]
    fn test_duration_defaults() {
        let cli = Cli::parse_from([
            "",
            "--listen-http-port",
            "111",
            "--registry-local-store-path",
            "/tmp",
        ]);

        assert_eq!(
            cli.registry.registry_min_version_age,
            Duration::from_secs(10)
        );
        assert_eq!(cli.health.health_check_interval, Duration::from_secs(1));
        assert_eq!(cli.health.health_update_interval, Duration::from_secs(5));
        assert_eq!(cli.health.health_check_timeout, Duration::from_secs(4));
        assert_eq!(
            cli.health.health_membership_fetch_interval,
            Duration::from_secs(10)
        );
        assert_eq!(
            cli.obs.obs_log_websocket_idle_timeout,
            Duration::from_secs(600)
        );
        assert_eq!(
            cli.obs.obs_log_anonymization_poll_interval,
            Duration::from_secs(60)
        );
        assert_eq!(
            cli.rate_limiting.rate_limit_generic_poll_interval,
            Duration::from_secs(30)
        );
        assert_eq!(
            cli.rate_limiting.rate_limit_generic_tti,
            Duration::from_secs(3600)
        );
        assert_eq!(cli.cache.cache_ttl, Duration::from_secs(1));
        assert_eq!(
            cli.subnet_read_state_cache.subnet_read_state_cache_ttl,
            Duration::from_secs(30)
        );
        assert_eq!(
            cli.subnet_read_state_cache
                .subnet_read_state_cache_body_timeout,
            Duration::from_secs(10)
        );
        assert_eq!(cli.bouncer.bouncer_ban_time, Duration::from_secs(600));
        assert_eq!(cli.bouncer.bouncer_bucket_ttl, Duration::from_secs(30));
        assert_eq!(cli.bouncer.bouncer_apply_interval, Duration::from_secs(1));
    }
}
