use duration_string::DurationString;
use regex;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer,
    pem::{self, PemObject},
};
use serde;
use serde::Deserialize;
use serde::Deserializer;
use serde::de::Error;
use std::collections::HashMap;
use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

/// Deserializes a [`Duration`] from a duration string such as `100ms`, `5s` or
/// `1m`: an integer followed by one of the units `ns`, `us`, `ms`, `s`, `m`,
/// `h`, `d`, `w` or `y` (see the `duration-string` crate).
fn deserialize_duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    DurationString::deserialize(deserializer).map(Duration::from)
}

#[derive(Debug, PartialEq, Eq, Default)]
pub enum Protocol {
    #[default]
    Http,
    Https {
        certificate: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    },
}

// `PrivateKeyDer` does not implement `Clone`, so derive it manually using its
// `clone_key()` helper.
impl Clone for Protocol {
    fn clone(&self) -> Self {
        match self {
            Protocol::Http => Protocol::Http,
            Protocol::Https { certificate, key } => Protocol::Https {
                certificate: certificate.clone(),
                key: key.clone_key(),
            },
        }
    }
}

impl TryFrom<&ListenOn> for Protocol {
    type Error = ListenOnParseError;
    fn try_from(other: &ListenOn) -> Result<Self, Self::Error> {
        let mut scheme = other.url.scheme();
        if scheme.is_empty() {
            scheme = "http";
        }

        match scheme {
            "http" => {
                if other.certificate_file.is_some() || other.key_file.is_some() {
                    Err(Self::Error::SSLOptionsNotAllowed)
                } else {
                    Ok(Self::Http)
                }
            }
            "https" => {
                if other.certificate_file.is_none() {
                    return Err(Self::Error::CertificateFileRequired);
                }
                if other.key_file.is_none() {
                    return Err(Self::Error::KeyFileRequired);
                }
                let certdata = std::fs::read(other.certificate_file.clone().unwrap());
                if let Err(err) = certdata {
                    return Err(Self::Error::CertificateFileReadError(err));
                }
                let keydata = std::fs::read(other.key_file.clone().unwrap());
                if let Err(err) = keydata {
                    return Err(Self::Error::KeyFileReadError(err));
                }

                let certs_parsed: Vec<CertificateDer<'static>> =
                    match CertificateDer::pem_slice_iter(&certdata.unwrap())
                        .collect::<Result<Vec<_>, _>>()
                    {
                        Ok(certs) => certs,
                        Err(err) => {
                            return Err(Self::Error::CertificateFileReadError(
                                std::io::Error::new(std::io::ErrorKind::InvalidData, err),
                            ));
                        }
                    };
                if certs_parsed.is_empty() {
                    return Err(Self::Error::CertificateFileReadError(
                        std::io::Error::other(format!(
                            "{} contains no certificates",
                            other.certificate_file.clone().unwrap().display()
                        )),
                    ));
                }

                let key = match PrivateKeyDer::from_pem_slice(&keydata.unwrap()) {
                    Ok(key) => key,
                    Err(pem::Error::NoItemsFound) => {
                        return Err(Self::Error::KeyFileReadError(std::io::Error::other(
                            format!(
                                "{} contains no private key",
                                other.key_file.clone().unwrap().display(),
                            ),
                        )));
                    }
                    Err(err) => {
                        return Err(Self::Error::KeyFileReadError(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            err,
                        )));
                    }
                };

                Ok(Self::Https {
                    certificate: certs_parsed,
                    key,
                })
            }
            _ => Err(Self::Error::InvalidURL(InvalidURLError::UnsupportedScheme(
                scheme.to_owned(),
            ))),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "snake_case")]
/// All possible actions to apply to metrics as part of a client request.
/// Actions in a list of actions are processed from first to last.
///
/// In YAML, an action without parameters is written as its name (`keep`), and
/// an action with parameters as a single-key mapping from its name to its
/// parameters (`reduce_time_resolution: {resolution: 30s}`).
pub enum LabelFilterAction {
    /// Keep the metric.
    Keep,
    /// Drop the metric.
    Drop,
    /// Cache the metric for an amount of time.
    ReduceTimeResolution {
        #[serde(deserialize_with = "deserialize_duration")]
        resolution: Duration,
    },
    /// Add an amount of random noise to a metric,
    /// in absolute terms.  Should never be used with
    /// counters!
    AddAbsoluteNoise { amplitude: f64, quantum: f64 },
}

fn anchored_regex<'de, D>(deserializer: D) -> Result<regex::Regex, D::Error>
where
    D: Deserializer<'de>,
{
    // This regex is to be anchored to ensure people familiar with
    // Prometheus rewrite rules (which this program is inspired by)
    // do not encounter surprises like overmatching.
    let s: String = Deserialize::deserialize(deserializer)?;
    let real = "^".to_string() + &s.to_string() + "$";
    match regex::Regex::new(real.as_str()) {
        Ok(regex) => Ok(regex),
        Err(err) => Err(D::Error::custom(err)),
    }
}

fn default_source_labels() -> Vec<String> {
    vec!["__name__".to_string()]
}

fn default_label_separator() -> String {
    ";".to_string()
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
/// Match each returned time series (to be processed) according to
/// the listed labels, concatenated according to the separator,
/// and matching with the specified regular expression, anchored
/// at beginning and end.
pub struct LabelFilter {
    #[serde(default = "default_source_labels")]
    pub source_labels: Vec<String>,
    #[serde(default = "default_label_separator")]
    pub separator: String,
    #[serde(deserialize_with = "anchored_regex")]
    pub regex: regex::Regex,
    pub actions: Vec<LabelFilterAction>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(try_from = "ListenOn")]
pub struct ListenerSpec {
    pub protocol: Protocol,
    pub sockaddr: SocketAddr,
    pub header_read_timeout: Duration,
    pub request_response_timeout: Duration,
    pub handler: String,
}

enum InvalidURLError {
    AddrParseError(std::net::AddrParseError),
    AddrResolveError(std::io::Error),
    InvalidAddressError(String),
    UnsupportedScheme(String),
    AuthenticationUnsupported,
    FragmentUnsupported,
}

impl std::fmt::Display for InvalidURLError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::AddrParseError(e) => {
                write!(f, "cannot parse address: {e}")
            }
            Self::AddrResolveError(e) => {
                write!(f, "cannot resolve address: {e}")
            }
            Self::InvalidAddressError(e) => {
                write!(f, "invalid address: {e}")
            }
            Self::UnsupportedScheme(scheme) => {
                write!(f, "the {scheme} protocol is not supported by this program",)
            }
            Self::AuthenticationUnsupported => {
                write!(f, "authentication is currently not supported")
            }
            Self::FragmentUnsupported => {
                write!(f, "fragments may not be specified")
            }
        }
    }
}

fn default_header_read_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_request_response_timeout() -> Duration {
    default_timeout() + Duration::from_secs(5)
}

fn default_cache_duration() -> Duration {
    Duration::ZERO
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// Specifies which host and port to listen on, and on which
/// HTTP handler (path) to respond to.
struct ListenOn {
    url: Url,
    certificate_file: Option<std::path::PathBuf>,
    key_file: Option<std::path::PathBuf>,
    #[serde(
        default = "default_header_read_timeout",
        deserialize_with = "deserialize_duration"
    )]
    header_read_timeout: Duration,
    #[serde(
        default = "default_request_response_timeout",
        deserialize_with = "deserialize_duration"
    )]
    request_response_timeout: Duration,
}

enum ListenOnParseError {
    InvalidURL(InvalidURLError),
    PortMissing,
    PortOutOfBoundsError(u16),
    QueryStringUnsupported,
    CertificateFileRequired,
    KeyFileRequired,
    CertificateFileReadError(std::io::Error),
    KeyFileReadError(std::io::Error),
    SSLOptionsNotAllowed,
}

impl std::fmt::Display for ListenOnParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::InvalidURL(e) => {
                write!(f, "listen URL not valid: {e}")
            }
            Self::PortMissing => {
                write!(f, "port missing from listen URL")
            }
            Self::PortOutOfBoundsError(e) => {
                write!(f, "port in listen URL out of bounds: {e}")
            }
            Self::QueryStringUnsupported => {
                write!(f, "query strings may not be specified in listen URL")
            }
            Self::CertificateFileRequired => {
                write!(f, "certificate_file is required for HTTPS")
            }
            Self::KeyFileRequired => {
                write!(f, "key_file is required for HTTPS https")
            }
            Self::CertificateFileReadError(e) => {
                write!(f, "could not read certificate file: {e}")
            }
            Self::KeyFileReadError(e) => {
                write!(f, "could not read key file: {e}")
            }
            Self::SSLOptionsNotAllowed => {
                write!(
                    f,
                    "options certificate_file and key_file are not allowed when serving plain HTTP"
                )
            }
        }
    }
}

impl From<std::net::AddrParseError> for ListenOnParseError {
    fn from(err: std::net::AddrParseError) -> Self {
        ListenOnParseError::InvalidURL(InvalidURLError::AddrParseError(err))
    }
}

impl From<std::io::Error> for ListenOnParseError {
    fn from(err: std::io::Error) -> Self {
        ListenOnParseError::InvalidURL(InvalidURLError::AddrResolveError(err))
    }
}

impl TryFrom<ListenOn> for ListenerSpec {
    type Error = ListenOnParseError;

    fn try_from(other: ListenOn) -> Result<Self, Self::Error> {
        let hostport = format!(
            "{}:{}",
            match other.url.host() {
                Some(h) => h.to_string(),
                None => "0.0.0.0".to_string(),
            },
            match other.url.port() {
                Some(p) => {
                    if p < 1024 {
                        return Err(Self::Error::PortOutOfBoundsError(p));
                    }
                    p
                }
                None => {
                    return Err(Self::Error::PortMissing);
                }
            }
        );
        let Some(sockaddr) = hostport.to_socket_addrs()?.next() else {
            return Err(Self::Error::InvalidURL(
                InvalidURLError::InvalidAddressError(hostport),
            ));
        };

        if !other.url.username().is_empty() || other.url.password().is_some() {
            return Err(Self::Error::InvalidURL(
                InvalidURLError::AuthenticationUnsupported,
            ));
        }
        if other.url.query().is_some() {
            return Err(Self::Error::QueryStringUnsupported);
        }
        if other.url.fragment().is_some() {
            return Err(Self::Error::InvalidURL(
                InvalidURLError::FragmentUnsupported,
            ));
        }
        let proto = Protocol::try_from(&other)?;

        Ok(ListenerSpec {
            protocol: proto,
            sockaddr,
            handler: other.url.path().to_owned(),
            header_read_timeout: other.header_read_timeout,
            request_response_timeout: other.request_response_timeout,
        })
    }
}

fn default_timeout() -> Duration {
    Duration::from_secs(30)
}

#[derive(Debug, Deserialize, Clone)]
#[serde(remote = "Self")]
/// Indicates to the proxy which backend server to fetch metrics from.
pub struct ConnectTo {
    pub url: Url,
    #[serde(default = "bool::default")]
    pub tolerate_bad_tls: bool,
    #[serde(default = "default_timeout", deserialize_with = "deserialize_duration")]
    pub timeout: Duration,
}

enum ConnectToParseError {
    InvalidURL(InvalidURLError),
}

impl std::fmt::Display for ConnectToParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::InvalidURL(e) => {
                write!(f, "connect URL not valid: {e}")
            }
        }
    }
}

impl<'de> Deserialize<'de> for ConnectTo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let other = ConnectTo::deserialize(deserializer)?;
        if !other.url.username().is_empty() || other.url.password().is_some() {
            return Err(serde::de::Error::custom(ConnectToParseError::InvalidURL(
                InvalidURLError::AuthenticationUnsupported,
            )));
        }
        if other.url.fragment().is_some() {
            return Err(serde::de::Error::custom(ConnectToParseError::InvalidURL(
                InvalidURLError::FragmentUnsupported,
            )));
        }
        let scheme = other.url.scheme();
        match scheme {
            "http" | "https" => {}
            _ => {
                return Err(serde::de::Error::custom(ConnectToParseError::InvalidURL(
                    InvalidURLError::UnsupportedScheme(scheme.to_owned()),
                )));
            }
        }

        Ok(other)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyEntry {
    listen_on: ListenerSpec,
    connect_to: ConnectTo,
    label_filters: Vec<LabelFilter>,
    #[serde(
        default = "default_cache_duration",
        deserialize_with = "deserialize_duration"
    )]
    cache_duration: Duration,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    proxies: Vec<ProxyEntry>,
    pub metrics: Option<ListenerSpec>,
}

#[derive(Debug)]
pub enum LoadError {
    ReadError(std::io::Error),
    ParseError(serde_saphyr::Error),
    ConflictingConfig(String),
    InvalidActionRegex(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            LoadError::ReadError(e) => write!(f, "cannot read configuration: {e}"),
            LoadError::ParseError(e) => write!(f, "cannot parse configuration: {e}"),
            LoadError::ConflictingConfig(e) => write!(f, "conflicting configuration: {e}"),
            LoadError::InvalidActionRegex(e) => {
                write!(f, "invalid action regular expression: {e}")
            }
        }
    }
}

impl From<std::io::Error> for LoadError {
    fn from(err: std::io::Error) -> Self {
        LoadError::ReadError(err)
    }
}

impl From<serde_saphyr::Error> for LoadError {
    fn from(err: serde_saphyr::Error) -> Self {
        LoadError::ParseError(err)
    }
}

impl TryFrom<PathBuf> for Config {
    type Error = LoadError;

    fn try_from(path: PathBuf) -> Result<Self, Self::Error> {
        struct IndexAndProtocol {
            index: usize,
            protocol: Protocol,
        }
        let f = std::fs::File::open(path.clone())?;
        let maybecfg: Result<Config, serde_saphyr::Error> = serde_saphyr::from_reader_with_options(
            f,
            serde_saphyr::options! {
                // Single-line error messages, without an excerpt of the file.
                with_snippet: false,
                // Pass repeated keys on to the configuration, which rejects repeated fields and
                // ignores unknown keys in `connect_to`.
                duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
            },
        );
        if let Err(error) = maybecfg {
            return Err(Self::Error::ParseError(error));
        }

        let cfg = maybecfg.unwrap();
        let mut by_host_port_handler = std::collections::HashMap::new();
        let mut by_host_port: HashMap<String, IndexAndProtocol> = std::collections::HashMap::new();
        for (index, element) in cfg.proxies.iter().enumerate() {
            let host_port_handler = format!(
                "{}/{}",
                element.listen_on.sockaddr, element.listen_on.handler
            );
            match by_host_port_handler.get(&host_port_handler) {
                Some(priorindex) => {
                    return Err(Self::Error::ConflictingConfig(format!(
                        "proxy {} in configuration proxies list contains the same host, port and handler as proxy {}; two proxies cannot listen on the same HTTP handler simultaneously",
                        priorindex + 1,
                        index + 1
                    )));
                }
                None => {
                    by_host_port_handler.insert(host_port_handler, index);
                }
            }

            let host_port = format!("{}", element.listen_on.sockaddr);
            match by_host_port.get(&host_port) {
                Some(prior) => {
                    if let Protocol::Https {
                        certificate: thiscert,
                        key: thiskey,
                    } = element.listen_on.protocol.clone()
                        && let Protocol::Https {
                            certificate: priorcert,
                            key: priorkey,
                        } = prior.protocol.clone()
                    {
                        if thiscert != priorcert {
                            return Err(Self::Error::ConflictingConfig(format!(
                                "proxy {} uses a different certificate from proxy {}; the same listening address must use the same certificate",
                                prior.index + 1,
                                index + 1
                            )));
                        }
                        if thiskey != priorkey {
                            return Err(Self::Error::ConflictingConfig(format!(
                                "proxy {} uses a different private key from proxy {}; the same listening address must use the same private key",
                                prior.index + 1,
                                index + 1
                            )));
                        }
                    }
                    if element.listen_on.protocol != prior.protocol {
                        return Err(Self::Error::ConflictingConfig(format!(
                            "proxy {} in configuration proxies list uses a protocol conflicting with proxy {} listening on the same host and port; the same listening address cannot serve both HTTP and HTTPS at the same time",
                            prior.index + 1,
                            index + 1
                        )));
                    }
                }
                None => {
                    by_host_port.insert(
                        host_port,
                        IndexAndProtocol {
                            index,
                            protocol: element.listen_on.protocol.clone(),
                        },
                    );
                }
            }
        }

        if let Some(telemetry) = &cfg.metrics
            && let Some(proxy) = by_host_port.get(&format!("{}", telemetry.sockaddr))
        {
            return Err(Self::Error::ConflictingConfig(format!(
                "telemetry configuration cannot reuse the host and port used by proxy {}",
                proxy.index + 1
            )));
        }

        Ok(cfg)
    }
}

#[derive(Debug, Clone)]
pub struct HttpProxyTarget {
    pub connect_to: ConnectTo,
    pub label_filters: Vec<LabelFilter>,
    pub cache_duration: Duration,
}

#[derive(Debug, Clone)]
pub struct HttpProxy {
    pub listen_on: ListenerSpec,
    pub handlers: HashMap<String, HttpProxyTarget>,
}

impl From<Config> for Vec<HttpProxy> {
    fn from(val: Config) -> Self {
        // This function is necessary because a config may specify multiple
        // listeners all on the same port and IP, each one with a different
        // proxy target, but the HTTP server cannot be told to listen to
        // the same host and port twice, so we have to group the configs
        // by listen port + listen IP.
        let mut servers: HashMap<String, HttpProxy> = HashMap::new();
        for proxy in val.proxies {
            let listen_on = proxy.listen_on;
            let serveraddr = format!("{}", listen_on.sockaddr);

            let newhandlers = HashMap::from([(
                listen_on.handler.clone(),
                HttpProxyTarget {
                    connect_to: proxy.connect_to,
                    label_filters: proxy.label_filters,
                    cache_duration: proxy.cache_duration,
                },
            )]);

            match servers.get(&serveraddr) {
                None => {
                    servers.insert(
                        serveraddr,
                        HttpProxy {
                            listen_on,
                            handlers: newhandlers,
                        },
                    );
                }
                Some(oldserver) => {
                    if !oldserver.handlers.contains_key(&listen_on.handler) {
                        servers.insert(
                            serveraddr,
                            HttpProxy {
                                listen_on: oldserver.listen_on.clone(),
                                handlers: oldserver
                                    .handlers
                                    .clone()
                                    .into_iter()
                                    .chain(newhandlers)
                                    .collect(),
                            },
                        );
                    }
                }
            }
        }
        servers.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Config {
        serde_saphyr::from_str(yaml).expect("configuration should parse")
    }

    #[test]
    fn durations_are_parsed_from_human_readable_strings() {
        let cfg = parse(
            r#"
proxies:
  - listen_on:
      url: http://127.0.0.1:18080/metrics
      header_read_timeout: 100ms
      request_response_timeout: 1m
    connect_to:
      url: http://localhost:9100/metrics
      timeout: 2s
    label_filters:
      - regex: node_cpu_.*
        actions:
          - reduce_time_resolution:
              resolution: 30s
          - keep
    cache_duration: 8s
"#,
        );
        let proxy = &cfg.proxies[0];
        assert_eq!(
            proxy.listen_on.header_read_timeout,
            Duration::from_millis(100)
        );
        assert_eq!(
            proxy.listen_on.request_response_timeout,
            Duration::from_secs(60)
        );
        assert_eq!(proxy.connect_to.timeout, Duration::from_secs(2));
        assert_eq!(proxy.cache_duration, Duration::from_secs(8));
        match &proxy.label_filters[0].actions[0] {
            LabelFilterAction::ReduceTimeResolution { resolution } => {
                assert_eq!(*resolution, Duration::from_secs(30));
            }
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn durations_have_documented_defaults() {
        let cfg = parse(
            r#"
proxies:
  - listen_on:
      url: http://127.0.0.1:18080/metrics
    connect_to:
      url: http://localhost:9100/metrics
    label_filters: []
"#,
        );
        let proxy = &cfg.proxies[0];
        assert_eq!(proxy.listen_on.header_read_timeout, Duration::from_secs(5));
        // Default connect timeout (30s) plus 5s.
        assert_eq!(
            proxy.listen_on.request_response_timeout,
            Duration::from_secs(35)
        );
        assert_eq!(proxy.connect_to.timeout, Duration::from_secs(30));
        assert_eq!(proxy.cache_duration, Duration::ZERO);
    }

    #[test]
    fn durations_without_a_unit_are_rejected() {
        let result: Result<Config, _> = serde_saphyr::from_str(
            r#"
proxies:
  - listen_on:
      url: http://127.0.0.1:18080/metrics
    connect_to:
      url: http://localhost:9100/metrics
    label_filters: []
    cache_duration: 8
"#,
        );
        assert!(result.is_err());
    }

    // A self-signed certificate for `localhost` and its private key, made with
    // `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes
    // -days 36500 -subj /CN=localhost`.
    const CERTIFICATE_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBfjCCASWgAwIBAgIUMb+4rcoLpm+4GQJqkq99fZuENeEwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTEyMjE1MTcwNVoYDzIxMjYxMDI5
MTUxNzA1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAT1aUtalAj8f2UG66U55UvMVvoog4/GQla/eG0USuRQ7qrVA1w8uX4u
SYXRVgLPPggRwWwDDUCaTqXIkfyd8hxKo1MwUTAdBgNVHQ4EFgQUKOA8yYEBgpGj
dUooCSQT6CuEeukwHwYDVR0jBBgwFoAUKOA8yYEBgpGjdUooCSQT6CuEeukwDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBFiwkVMiQ4KpAgoE42E7Yu
XM1VDJL26Ep+/HjSTy0xewIgXzeRNscopktpI3JilgtOTVP/k2WPXRuEj8jByyLY
QZA=
-----END CERTIFICATE-----
";
    const KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg9DNULJaY6JTqE4Qq
xJGCXGyzX2nbD5T2mYZCPQd1fqehRANCAAT1aUtalAj8f2UG66U55UvMVvoog4/G
Qla/eG0USuRQ7qrVA1w8uX4uSYXRVgLPPggRwWwDDUCaTqXIkfyd8hxK
-----END PRIVATE KEY-----
";

    /// Parses a configuration whose only proxy listens on HTTPS, with
    /// `certificate` and `key` as the contents of its certificate and key
    /// files.
    fn parse_https(certificate: &str, key: &str) -> Result<Config, serde_saphyr::Error> {
        let dir = tempfile::tempdir().unwrap();
        let certificate_file = dir.path().join("cert.pem");
        let key_file = dir.path().join("key.pem");
        std::fs::write(&certificate_file, certificate).unwrap();
        std::fs::write(&key_file, key).unwrap();
        serde_saphyr::from_str(&format!(
            r#"
proxies:
  - listen_on:
      url: https://127.0.0.1:18443/metrics
      certificate_file: {certificate_file:?}
      key_file: {key_file:?}
    connect_to:
      url: http://localhost:9100/metrics
    label_filters: []
"#
        ))
    }

    #[test]
    fn https_listener_loads_its_certificate_and_key() {
        let cfg = parse_https(CERTIFICATE_PEM, KEY_PEM).expect("configuration should parse");
        match &cfg.proxies[0].listen_on.protocol {
            Protocol::Https { certificate, key } => {
                assert_eq!(certificate.len(), 1);
                assert!(matches!(key, PrivateKeyDer::Pkcs8(_)));
            }
            Protocol::Http => panic!("expected an HTTPS listener"),
        }
    }

    #[test]
    fn https_listener_rejects_a_key_file_without_a_private_key() {
        let err = parse_https(CERTIFICATE_PEM, "").unwrap_err().to_string();
        assert!(err.contains("could not read key file: "), "{err}");
        assert!(err.contains("contains no private key"), "{err}");
    }

    #[test]
    fn https_listener_rejects_a_certificate_without_an_end_line() {
        let certificate = CERTIFICATE_PEM.replace("-----END CERTIFICATE-----\n", "");
        let err = parse_https(&certificate, KEY_PEM).unwrap_err().to_string();
        assert!(
            err.contains("could not read certificate file: missing section end marker"),
            "{err}"
        );
    }

    /// Describes what the proxy does with a parsed configuration, one line per
    /// proxy and one per label filter.
    fn describe(cfg: &Config) -> Vec<String> {
        let mut lines = vec![];
        for proxy in &cfg.proxies {
            lines.push(format!(
                "{} {} https={} {:?} {:?} -> {} tolerate_bad_tls={} {:?} cache={:?}",
                proxy.listen_on.sockaddr,
                proxy.listen_on.handler,
                matches!(proxy.listen_on.protocol, Protocol::Https { .. }),
                proxy.listen_on.header_read_timeout,
                proxy.listen_on.request_response_timeout,
                proxy.connect_to.url,
                proxy.connect_to.tolerate_bad_tls,
                proxy.connect_to.timeout,
                proxy.cache_duration,
            ));
            for filter in &proxy.label_filters {
                lines.push(format!(
                    "  {:?} {:?} {} {:?}",
                    filter.source_labels,
                    filter.separator,
                    filter.regex.as_str(),
                    filter.actions,
                ));
            }
        }
        if let Some(metrics) = &cfg.metrics {
            lines.push(format!("metrics {} {}", metrics.sockaddr, metrics.handler));
        }
        lines
    }

    /// Loads a configuration file the way the proxy does.
    fn load(yaml: &str) -> Result<Config, LoadError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metrics-proxy.yaml");
        std::fs::write(&path, yaml).unwrap();
        Config::try_from(path)
    }

    #[test]
    fn label_filters_are_parsed() {
        let cfg = load(
            r#"
proxies:
  - listen_on:
      url: http://[::1]:18080/metrics
    connect_to:
      url: https://[::1]:9100/metrics
      tolerate_bad_tls: true
    label_filters:
      - regex: .*
        actions:
          - drop
      # Unit actions are names, actions with parameters are single-key maps.
      - regex: node_hwmon_temp_celsius
        actions:
          - add_absolute_noise:
              amplitude: 3
              quantum: 0.25
          - reduce_time_resolution:
              resolution: 30s
      - regex: node_filesystem_device_error;tmpfs
        source_labels:
          - __name__
          - fstype
        actions:
          - drop
      - regex: flow|style
        separator: "|"
        actions: [keep, {reduce_time_resolution: {resolution: 1s}}]
"#,
        )
        .unwrap();
        assert_eq!(
            describe(&cfg),
            vec![
                "[::1]:18080 /metrics https=false 5s 35s -> https://[::1]:9100/metrics tolerate_bad_tls=true 30s cache=0ns",
                r#"  ["__name__"] ";" ^.*$ [Drop]"#,
                r#"  ["__name__"] ";" ^node_hwmon_temp_celsius$ [AddAbsoluteNoise { amplitude: 3.0, quantum: 0.25 }, ReduceTimeResolution { resolution: 30s }]"#,
                r#"  ["__name__", "fstype"] ";" ^node_filesystem_device_error;tmpfs$ [Drop]"#,
                r#"  ["__name__"] "|" ^flow|style$ [Keep, ReduceTimeResolution { resolution: 1s }]"#,
            ]
        );
    }

    #[test]
    fn label_filter_actions_must_name_one_known_action() {
        for actions in [
            "[frob]",
            "[reduce_time_resolution]",
            "[{reduce_time_resolution: {resolution: 1s}, keep: null}]",
            "[{add_absolute_noise: {amplitude: 1}}]",
            "[{keep: {}}]",
        ] {
            let result = load(&format!(
                "
proxies:
  - listen_on:
      url: http://127.0.0.1:18080/metrics
    connect_to:
      url: http://localhost:9100/metrics
    label_filters:
      - regex: .*
        actions: {actions}
"
            ));
            assert!(result.is_err(), "{actions}");
        }
    }

    #[test]
    fn repeated_unknown_keys_are_ignored_and_repeated_fields_rejected() {
        let config = |connect_to_keys: &str| {
            format!(
                "
proxies:
  - listen_on:
      url: http://127.0.0.1:18080/metrics
    connect_to:
      url: http://localhost:9100/metrics
{connect_to_keys}    label_filters: []
"
            )
        };
        let cfg = load(&config("      foo: 5s\n      foo: 6s\n")).unwrap();
        assert_eq!(
            describe(&cfg),
            vec![
                "127.0.0.1:18080 /metrics https=false 5s 35s -> http://localhost:9100/metrics tolerate_bad_tls=false 30s cache=0ns"
            ]
        );
        let err = load(&config("      timeout: 5s\n      timeout: 6s\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate field `timeout`"), "{err}");
    }

    #[test]
    fn example_config_is_parsed() {
        let cfg = load(include_str!("../example-config.yaml")).unwrap();
        assert_eq!(
            describe(&cfg),
            vec![
                "0.0.0.0:18080 /proxy https=false 5s 5s -> http://localhost:9100/metrics tolerate_bad_tls=true 30s cache=1s",
                r#"  ["__name__"] ";" ^.*$ [Drop]"#,
                r#"  ["__name__"] ";" ^node_cpu_.*$ [ReduceTimeResolution { resolution: 5s }, Keep]"#,
                r#"  ["__name__"] ";" ^node_hwmon_temp_celsius$ [ReduceTimeResolution { resolution: 5s }, Keep]"#,
                "0.0.0.0:18080 /proxy2 https=false 5s 35s -> http://localhost:9100/metrics tolerate_bad_tls=false 30s cache=1s",
                r#"  ["__name__"] ";" ^.*$ [Drop]"#,
                r#"  ["__name__"] ";" ^node_cpu_.*$ [ReduceTimeResolution { resolution: 5s }, Keep]"#,
                "metrics 127.0.0.1:18081 /metrics",
            ]
        );
    }
}
