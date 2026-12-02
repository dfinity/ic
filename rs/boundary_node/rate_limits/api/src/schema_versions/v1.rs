use std::{
    fmt::{self, Display},
    time::Duration,
};

use crate::humantime::{format_duration, parse_duration};
use candid::Principal;
use ipnet::IpNet;
use regex::Regex;
use serde::{
    Deserialize, Serialize,
    de::{self, Deserializer, Error},
    ser::Serializer,
};

pub const SCHEMA_VERSION: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestType {
    Unknown,
    QueryV2,
    QueryV3,
    #[serde(alias = "call")]
    CallV2,
    #[serde(alias = "sync_call")]
    CallV3,
    CallV4,
    ReadStateV2,
    ReadStateV3,
    ReadStateSubnetV2,
    ReadStateSubnetV3,
}

/// Implement serde parser for Action
struct ActionVisitor;
impl de::Visitor<'_> for ActionVisitor {
    type Value = Action;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(
            formatter,
            "a rate limit spec in <count>/<duration> format e.g. '100/30s' or 'block'"
        )
    }

    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if s == "block" {
            return Ok(Action::Block);
        } else if s == "pass" {
            return Ok(Action::Pass);
        }

        let (count, interval) = s
            .split_once('/')
            .ok_or(de::Error::custom("invalid limit format"))?;

        let count = count.parse::<u32>().map_err(de::Error::custom)?;
        let interval = parse_duration(interval).map_err(de::Error::custom)?;

        if count == 0 || interval == Duration::ZERO {
            return Err(de::Error::custom("count and interval should be > 0"));
        }

        Ok(Action::Limit(count, interval))
    }
}

#[derive(Clone, Eq, PartialEq, Debug, Default)]
pub enum Action {
    #[default]
    Pass,
    Block,
    Limit(u32, Duration),
}

impl<'de> Deserialize<'de> for Action {
    fn deserialize<D>(deserializer: D) -> Result<Action, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(ActionVisitor)
    }
}

impl Serialize for Action {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => write!(f, "pass"),
            Self::Block => write!(f, "block"),
            Self::Limit(l, d) => write!(f, "{l}/{}", format_duration(*d)),
        }
    }
}

// Checks that u8 is <= 32
fn de_le_32<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let v = u8::deserialize(deserializer)?;
    if v > 32 {
        return Err(D::Error::custom("v4 prefix must be <=32"));
    }

    Ok(v)
}

// Checks that u8 is <= 128
fn de_le_128<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let v = u8::deserialize(deserializer)?;
    if v > 128 {
        return Err(D::Error::custom("v6 prefix must be <=128"));
    }

    Ok(v)
}

/// IP prefix lengths for v4 and v6
/// v4 must be <= 32, v6 <= 128
#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct IpPrefixes {
    #[serde(deserialize_with = "de_le_32")]
    pub v4: u8,
    #[serde(deserialize_with = "de_le_128")]
    pub v6: u8,
}

impl std::fmt::Display for IpPrefixes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v4: {}, v6: {}", self.v4, self.v6)
    }
}

/// Defines the rate-limit rule to be stored in the canister
#[derive(Clone, Deserialize, Serialize, Debug, Default)]
#[serde(remote = "Self")]
pub struct RateLimitRule {
    pub canister_id: Option<Principal>,
    pub subnet_id: Option<Principal>,
    pub sender_id: Option<Principal>,
    #[serde(default, with = "serde_regex")]
    pub methods_regex: Option<Regex>,
    pub ip: Option<IpNet>,
    pub request_types: Option<Vec<RequestType>>,
    pub ip_prefix_group: Option<IpPrefixes>,
    pub limit: Action,
}

/// Regex does not implement Eq, so do it manually
impl PartialEq for RateLimitRule {
    fn eq(&self, other: &Self) -> bool {
        self.methods_regex.as_ref().map(|x| x.as_str())
            == other.methods_regex.as_ref().map(|x| x.as_str())
            && self.request_types == other.request_types
            && self.canister_id == other.canister_id
            && self.subnet_id == other.subnet_id
            && self.sender_id == other.sender_id
            && self.ip == other.ip
            && self.ip_prefix_group == other.ip_prefix_group
            && self.limit == other.limit
    }
}
impl Eq for RateLimitRule {}

impl<'de> Deserialize<'de> for RateLimitRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let this = Self::deserialize(deserializer)?;

        if this.ip_prefix_group.is_some() && !matches!(this.limit, Action::Limit(_, _)) {
            return Err(D::Error::custom(
                "ip_prefix_group only makes sense with 'limit' set to an actual ratelimit",
            ));
        }

        if this.canister_id.is_none()
            && this.subnet_id.is_none()
            && this.sender_id.is_none()
            && this.methods_regex.is_none()
            && this.request_types.is_none()
            && this.ip.is_none()
        {
            return Err(D::Error::custom(
                "at least one filtering condition must be specified",
            ));
        }

        Ok(this)
    }
}

impl Serialize for RateLimitRule {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Self::serialize(self, serializer)
    }
}

impl std::fmt::Display for RateLimitRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CanisterID: {}, SubnetID: {}, SenderID: {}, Request Types: {:?}, Methods: {}, IP: {}, IP Prefix: {}, Limit: {}",
            format_option(&self.canister_id),
            format_option(&self.subnet_id),
            format_option(&self.sender_id),
            self.request_types,
            format_option(&self.methods_regex),
            format_option(&self.ip),
            format_option(&self.ip_prefix_group),
            self.limit,
        )
    }
}

fn format_option<T: Display>(v: &Option<T>) -> String {
    match v {
        Some(p) => p.to_string(),
        None => "None".to_string(),
    }
}

impl RateLimitRule {
    pub fn to_bytes_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn to_bytes_yaml(&self) -> Result<Vec<u8>, serde_saphyr::SerializeError> {
        let options = serde_saphyr::ser_options! {
            // Quote only strings that YAML 1.2 would read as another type, without a `%YAML`
            // directive.
            yaml_12: true,
            no_lang_directive: true,
            // Keep long strings on one line instead of folding them.
            folded_wrap_chars: usize::MAX,
        };
        serde_saphyr::to_string_with_options(self, options).map(|x| x.into())
    }

    pub fn from_bytes_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    pub fn from_bytes_yaml(bytes: &[u8]) -> Result<Self, serde_saphyr::Error> {
        serde_saphyr::from_slice_with_options(bytes, yaml_options())
    }

    /// Parses a YAML list of rules. A document without content, such as an empty file or a
    /// lone `---`, is an empty list.
    pub fn list_from_bytes_yaml(bytes: &[u8]) -> Result<Vec<Self>, serde_saphyr::Error> {
        let rules: Option<Vec<Self>> =
            serde_saphyr::from_slice_with_options(bytes, yaml_options())?;
        Ok(rules.unwrap_or_default())
    }
}

/// Options for reading rules from YAML, or from the JSON that the rate-limit canister stores.
fn yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        // Single-line error messages, without an excerpt of the input.
        with_snippet: false,
        // Pass repeated keys on to the rule, which ignores unknown fields and rejects repeated
        // ones.
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
    }
}

#[cfg(test)]
mod test {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        str::FromStr,
    };

    use super::*;
    use indoc::indoc;
    use serde::de::IntoDeserializer;

    #[test]
    fn test_action() {
        assert_eq!((Action::Block).to_string(), "block");
        assert_eq!(
            (Action::Limit(30, Duration::from_secs(3601))).to_string(),
            "30/1h 1s"
        );

        assert_eq!(
            serde_saphyr::from_slice::<Action>(b"block").unwrap(),
            Action::Block,
        );
        assert_eq!(
            serde_saphyr::from_slice::<Action>(b"30/1h 1s").unwrap(),
            Action::Limit(30, Duration::from_secs(3601))
        );
    }

    #[test]
    fn test_rules() {
        let rule_raw = indoc! {"
        canister_id: aaaaa-aa
        methods_regex: ^.*$
        ip: 10.1.1.0/24
        ip_prefix_group:
          v4: 24
          v6: 64
        limit: 100/1s
        "};

        let rule = RateLimitRule::from_bytes_yaml(rule_raw.as_bytes()).unwrap();
        assert_eq!(
            rule,
            RateLimitRule {
                canister_id: Some(Principal::from_text("aaaaa-aa").unwrap()),
                subnet_id: None,
                sender_id: None,
                methods_regex: Some(Regex::new("^.*$").unwrap()),
                request_types: None,
                ip: Some(IpNet::new_assert(
                    IpAddr::V4(Ipv4Addr::new(10, 1, 1, 0)),
                    24
                )),
                ip_prefix_group: Some(IpPrefixes { v4: 24, v6: 64 }),
                limit: Action::Limit(100, Duration::from_secs(1)),
            }
        );

        // Bad prefix lengths
        let rule_raw = indoc! {"
        canister_id: aaaaa-aa
        methods_regex: ^.*$
        ip: 10.1.1.0/24
        ip_prefix_group:
          v4: 33
          v6: 64
        limit: 100/1s
        "};

        assert!(
            RateLimitRule::from_bytes_yaml(rule_raw.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("v4 prefix must be")
        );

        let rule_raw = indoc! {"
        canister_id: aaaaa-aa
        methods_regex: ^.*$
        ip: 10.1.1.0/24
        ip_prefix_group:
          v4: 24
          v6: 129
        limit: 100/1s
        "};

        assert!(
            RateLimitRule::from_bytes_yaml(rule_raw.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("v6 prefix must be")
        );

        // limit: block with ip prefixes
        let rule_raw = indoc! {"
        canister_id: aaaaa-aa
        methods_regex: ^.*$
        ip: 10.1.1.0/24
        ip_prefix_group:
          v4: 24
          v6: 64
        limit: block
        "};

        assert!(
            RateLimitRule::from_bytes_yaml(rule_raw.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("ip_prefix_group only makes sense with")
        );

        // No conditions
        let rule_raw = indoc! {"
        ip_prefix_group:
            v4: 24
            v6: 64
        limit: 100/1s
        "};

        assert!(
            RateLimitRule::from_bytes_yaml(rule_raw.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("at least one filtering condition must be")
        );

        let rules = indoc! {"
        - canister_id: aaaaa-aa
          methods_regex: ^.*$
          ip: 2001:db8::/32
          limit: 100/1s

        - canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          methods_regex: ^(foo|bar)$
          limit: 60/1m

        - subnet_id: 3hhby-wmtmw-umt4t-7ieyg-bbiig-xiylg-sblrt-voxgt-bqckd-a75bf-rqe
          canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          limit: 90/1m

        - canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          methods_regex: ^(foo|bar)$
          limit: block

        - canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          request_types:
            - query_v2
          methods_regex: ^(foo|bar)$
          limit: block

        - canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          request_types:
            - query_v2
            - call_v3
          limit: block

        - canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          request_types:
            - call_v2
            - call_v3
          limit: pass

        - sender_id: 2vxsx-fae
          limit: block

        - canister_id: aaaaa-aa
          sender_id: 2vxsx-fae
          limit: 100/1s
          "};

        let rules = RateLimitRule::list_from_bytes_yaml(rules.as_bytes()).unwrap();

        assert_eq!(
            rules,
            vec![
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("aaaaa-aa").unwrap()),
                    request_types: None,
                    methods_regex: Some(Regex::new("^.*$").unwrap()),
                    ip: Some(IpNet::new_assert(
                        IpAddr::V6(Ipv6Addr::from_str("2001:db8::").unwrap()),
                        32
                    )),
                    ip_prefix_group: None,
                    limit: Action::Limit(100, Duration::from_secs(1)),
                },
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: None,
                    methods_regex: Some(Regex::new("^(foo|bar)$").unwrap()),
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Limit(60, Duration::from_secs(60)),
                },
                RateLimitRule {
                    subnet_id: Some(
                        Principal::from_text(
                            "3hhby-wmtmw-umt4t-7ieyg-bbiig-xiylg-sblrt-voxgt-bqckd-a75bf-rqe"
                        )
                        .unwrap()
                    ),
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: None,
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Limit(90, Duration::from_secs(60)),
                },
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: None,
                    methods_regex: Some(Regex::new("^(foo|bar)$").unwrap()),
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Block,
                },
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: Some(vec![RequestType::QueryV2]),
                    methods_regex: Some(Regex::new("^(foo|bar)$").unwrap()),
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Block,
                },
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: Some(vec![RequestType::QueryV2, RequestType::CallV3]),
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Block,
                },
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: Some(vec![RequestType::CallV2, RequestType::CallV3]),
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Pass,
                },
                // A rule with only a sender_id is valid (sender_id is a filtering condition)
                RateLimitRule {
                    subnet_id: None,
                    sender_id: Some(Principal::from_text("2vxsx-fae").unwrap()),
                    canister_id: None,
                    request_types: None,
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Block,
                },
                // sender_id combines with other conditions
                RateLimitRule {
                    subnet_id: None,
                    sender_id: Some(Principal::from_text("2vxsx-fae").unwrap()),
                    canister_id: Some(Principal::from_text("aaaaa-aa").unwrap()),
                    request_types: None,
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Limit(100, Duration::from_secs(1)),
                },
            ],
        );

        // Bad canister
        let rules = indoc! {"
        - canister_id: aaaaa-zzz
          limit: 100/1s
        "};
        assert_eq!(
            rules_error(rules),
            "CRC32 check sequence doesn't match with calculated from Principal bytes. at line 1, column 16"
        );

        // Bad regex
        let rules = indoc! {"
        - canister_id: aaaaa-aa
          methods_regex: foo(bar
          limit: 100/1s
        "};
        // The message escapes the line breaks of the regex error.
        assert_eq!(
            rules_error(rules),
            r"regex parse error:\n    foo(bar\n       ^\nerror: unclosed group at line 2, column 18"
        );

        // Bad limits
        let rules = indoc! {"
        - canister_id: aaaaa-aa
          limit: 100/
        "};
        assert_eq!(rules_error(rules), "value was empty at line 2, column 10");

        let rules = indoc! {"
        - canister_id: aaaaa-aa
          limit: /100s
        "};
        assert_eq!(
            rules_error(rules),
            "cannot parse integer from empty string at line 2, column 10"
        );

        let rules = indoc! {"
        - canister_id: aaaaa-aa
          limit: /
        "};
        assert_eq!(
            rules_error(rules),
            "cannot parse integer from empty string at line 2, column 10"
        );

        let rules = indoc! {"
        - canister_id: aaaaa-aa
          limit: 0/1s
        "};
        assert_eq!(
            rules_error(rules),
            "count and interval should be > 0 at line 2, column 10"
        );

        let rules = indoc! {"
        - canister_id: aaaaa-aa
          limit: 1/0s
        "};
        assert_eq!(
            rules_error(rules),
            "count and interval should be > 0 at line 2, column 10"
        );

        let rules = indoc! {"
        - canister_id: aaaaa-aa
          limit: 1/1
        "};
        assert_eq!(
            rules_error(rules),
            "time unit needed, for example 1sec or 1ms at line 2, column 10"
        );

        // Bad request type
        let rules = indoc! {"
        - canister_id: aaaaa-aa
          request_types: [blah]
          limit: 10/1s
        "};
        assert_eq!(
            rules_error(rules),
            "unknown variant `blah`, expected one of unknown, query_v2, query_v3, call, call_v2, \
             call_v3, sync_call, call_v4, read_state_v2, read_state_v3, read_state_subnet_v2, \
             read_state_subnet_v3 at line 2, column 19"
        );

        // Backwards compatibility for call_v2 (call) and call_v3 (sync_call)
        let rules = indoc! {"
        - canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          request_types:
            - call
          limit: block

        - canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
          request_types:
            - sync_call
          limit: pass

        - canister_id: aaaaa-aa
          request_types:
            - call
            - sync_call
          limit: pass
          "};

        let rules = RateLimitRule::list_from_bytes_yaml(rules.as_bytes()).unwrap();

        assert_eq!(
            rules,
            vec![
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: Some(vec![RequestType::CallV2]),
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Block,
                },
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
                    request_types: Some(vec![RequestType::CallV3]),
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Pass,
                },
                RateLimitRule {
                    subnet_id: None,
                    sender_id: None,
                    canister_id: Some(Principal::from_text("aaaaa-aa").unwrap()),
                    request_types: Some(vec![RequestType::CallV2, RequestType::CallV3]),
                    methods_regex: None,
                    ip: None,
                    ip_prefix_group: None,
                    limit: Action::Pass,
                },
            ],
        );
    }

    #[test]
    fn test_action_parse_and_format() {
        fn limit(count: u32, millis: u64) -> Action {
            Action::Limit(count, Duration::from_millis(millis))
        }

        // Inputs and their parsed and formatted limits, or the errors' messages.
        let limits = [
            ("block", Ok((Action::Block, "block"))),
            ("pass", Ok((Action::Pass, "pass"))),
            ("100/1s", Ok((limit(100, 1000), "100/1s"))),
            ("60/1m", Ok((limit(60, 60_000), "60/1m"))),
            ("90/1m", Ok((limit(90, 60_000), "90/1m"))),
            ("30/1h 1s", Ok((limit(30, 3_601_000), "30/1h 1s"))),
            ("60/1s", Ok((limit(60, 1000), "60/1s"))),
            ("2/1h", Ok((limit(2, 3_600_000), "2/1h"))),
            ("10/1h", Ok((limit(10, 3_600_000), "10/1h"))),
            ("20/1h", Ok((limit(20, 3_600_000), "20/1h"))),
            ("1/10s", Ok((limit(1, 10_000), "1/10s"))),
            ("10/1m", Ok((limit(10, 60_000), "10/1m"))),
            ("2500/1s", Ok((limit(2500, 1000), "2500/1s"))),
            ("5/1min", Ok((limit(5, 60_000), "5/1m"))),
            ("10/1s", Ok((limit(10, 1000), "10/1s"))),
            ("100/30s", Ok((limit(100, 30_000), "100/30s"))),
            ("300/1m", Ok((limit(300, 60_000), "300/1m"))),
            ("1/1.5s", Ok((limit(1, 1500), "1/1s 500ms"))),
            ("1/500ms", Ok((limit(1, 500), "1/500ms"))),
            ("500/1h", Ok((limit(500, 3_600_000), "500/1h"))),
            ("100/", Err("value was empty")),
            ("/100s", Err("cannot parse integer from empty string")),
            ("/", Err("cannot parse integer from empty string")),
            ("0/1s", Err("count and interval should be > 0")),
            ("1/0s", Err("count and interval should be > 0")),
            ("1/1", Err("time unit needed, for example 1sec or 1ms")),
            ("1/0", Err("count and interval should be > 0")),
            ("-1/1s", Err("invalid digit found in string")),
            ("1/-1s", Err("expected number at 0")),
            ("Block", Err("invalid limit format")),
            ("1/1s/1s", Err("invalid character at 2")),
            ("1 /1s", Err("invalid digit found in string")),
            ("1/ 1s", Ok((limit(1, 1000), "1/1s"))),
        ];

        for (input, expected) in limits {
            let deserializer: de::value::StrDeserializer<'_, de::value::Error> =
                input.into_deserializer();
            let parsed = Action::deserialize(deserializer).map_err(|err| err.to_string());
            match expected {
                Ok((action, formatted)) => {
                    assert_eq!(parsed.as_ref(), Ok(&action), "input: {input:?}");
                    assert_eq!(action.to_string(), formatted, "input: {input:?}");
                }
                Err(err) => assert_eq!(parsed, Err(err.to_string()), "input: {input:?}"),
            }
        }
    }

    fn rule_with_all_fields() -> RateLimitRule {
        RateLimitRule {
            canister_id: Some(Principal::from_text("aaaaa-aa").unwrap()),
            subnet_id: Some(
                Principal::from_text(
                    "3hhby-wmtmw-umt4t-7ieyg-bbiig-xiylg-sblrt-voxgt-bqckd-a75bf-rqe",
                )
                .unwrap(),
            ),
            sender_id: Some(Principal::from_text("2vxsx-fae").unwrap()),
            methods_regex: Some(Regex::new("^(foo|bar)$").unwrap()),
            ip: Some(IpNet::from_str("2001:db8::/32").unwrap()),
            request_types: Some(vec![RequestType::QueryV2, RequestType::CallV3]),
            ip_prefix_group: Some(IpPrefixes { v4: 24, v6: 64 }),
            limit: Action::Limit(100, Duration::from_secs(3601)),
        }
    }

    // A regex that YAML has to quote: it starts with a flow indicator and contains `: `,
    // ` #`, both kinds of quotes and a backslash.
    fn rule_with_special_characters() -> RateLimitRule {
        RateLimitRule {
            canister_id: Some(Principal::from_text("5s2ji-faaaa-aaaaa-qaaaq-cai").unwrap()),
            methods_regex: Some(Regex::new(r#"[a-z]+: #"x" 'y' \.z"#).unwrap()),
            ip: Some(IpNet::from_str("::1/128").unwrap()),
            limit: Action::Block,
            ..Default::default()
        }
    }

    // The rate-limit canister stores rules as JSON (see `to_bytes_json`), which ic-boundary
    // reads with `from_bytes_yaml`.
    #[test]
    fn test_json_rules() {
        for rule in [rule_with_all_fields(), rule_with_special_characters()] {
            let json = rule.to_bytes_json().unwrap();
            assert_eq!(RateLimitRule::from_bytes_yaml(&json).unwrap(), rule);
        }

        let json = indoc! {r#"
        {
          "canister_id": "aaaaa-aa",
          "methods_regex": "^caf\u00e9\\.\/x$",
          "request_types": ["call", "query_v2"],
          "ip": null,
          "ip_prefix_group": {"v4": 24, "v6": 64},
          "limit": "10/1m"
        }
        "#};
        assert_eq!(
            RateLimitRule::from_bytes_yaml(json.as_bytes()).unwrap(),
            RateLimitRule {
                canister_id: Some(Principal::from_text("aaaaa-aa").unwrap()),
                methods_regex: Some(Regex::new(r"^café\./x$").unwrap()),
                request_types: Some(vec![RequestType::CallV2, RequestType::QueryV2]),
                ip_prefix_group: Some(IpPrefixes { v4: 24, v6: 64 }),
                limit: Action::Limit(10, Duration::from_secs(60)),
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_to_bytes_yaml() {
        for (rule, expected) in [
            (
                rule_with_all_fields(),
                indoc! {"
                canister_id: aaaaa-aa
                subnet_id: 3hhby-wmtmw-umt4t-7ieyg-bbiig-xiylg-sblrt-voxgt-bqckd-a75bf-rqe
                sender_id: 2vxsx-fae
                methods_regex: ^(foo|bar)$
                ip: 2001:db8::/32
                request_types:
                - query_v2
                - call_v3
                ip_prefix_group:
                  v4: 24
                  v6: 64
                limit: 100/1h 1s
                "},
            ),
            (
                rule_with_special_characters(),
                indoc! {r#"
                canister_id: 5s2ji-faaaa-aaaaa-qaaaq-cai
                subnet_id: null
                sender_id: null
                methods_regex: "[a-z]+: #\"x\" 'y' \\.z"
                ip: "::1/128"
                request_types: null
                ip_prefix_group: null
                limit: block
                "#},
            ),
        ] {
            let yaml = String::from_utf8(rule.to_bytes_yaml().unwrap()).unwrap();
            assert_eq!(yaml, expected);
            assert_eq!(
                RateLimitRule::from_bytes_yaml(yaml.as_bytes()).unwrap(),
                rule
            );
        }
    }

    fn rules_error(rules: &str) -> String {
        RateLimitRule::list_from_bytes_yaml(rules.as_bytes())
            .unwrap_err()
            .to_string()
    }

    fn block_aaaaa_aa() -> RateLimitRule {
        RateLimitRule {
            canister_id: Some(Principal::from_text("aaaaa-aa").unwrap()),
            limit: Action::Block,
            ..Default::default()
        }
    }

    #[test]
    fn test_documents_without_rules() {
        for rules in [
            "",
            "# No rules\n",
            "---\n",
            "---\n# All rules removed:\n# - canister_id: aaaaa-aa\n#   limit: block\n",
            "%YAML 1.2\n---\n",
            "---\n...\n",
            "[]\n",
        ] {
            assert_eq!(
                RateLimitRule::list_from_bytes_yaml(rules.as_bytes()).unwrap(),
                vec![],
                "{rules:?}"
            );
        }
    }

    #[test]
    fn test_repeated_keys() {
        // Repeated unknown keys are ignored.
        let rules = indoc! {"
        - canister_id: aaaaa-aa
          limit: block
          unknown: 1
          unknown: {a: 1, a: 2}
        "};
        assert_eq!(
            RateLimitRule::list_from_bytes_yaml(rules.as_bytes()).unwrap(),
            vec![block_aaaaa_aa()]
        );
        let json = br#"{"canister_id":"aaaaa-aa","limit":"block","x":1,"x":{"a":1,"a":2}}"#;
        assert_eq!(
            RateLimitRule::from_bytes_yaml(json).unwrap(),
            block_aaaaa_aa()
        );

        // Repeated fields are rejected.
        let rules = indoc! {"
        - canister_id: aaaaa-aa
          canister_id: aaaaa-aa
          limit: block
        "};
        assert_eq!(
            rules_error(rules),
            "duplicate field `canister_id` at line 1, column 3"
        );
    }
}
