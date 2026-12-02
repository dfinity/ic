use crate::bounded_bytes::{deserialize_bounded_option_blob, deserialize_bounded_text};
use crate::{BoundedVec, DataSize, Payload};
use candid::{CandidType, Deserialize};
use ic_base_types::PrincipalId;
use serde::Serialize;

/// Struct used for encoding/decoding
/// ```text
/// record {
///   response : http_response;
///   context : blob;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct TransformArgs {
    pub response: CanisterHttpResponsePayload,
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
}

impl Payload<'_> for TransformArgs {}

// Encapsulating the corresponding candid `func` type.
candid::define_function!(pub TransformFunc : (TransformArgs) -> (CanisterHttpResponsePayload) query);

/// Struct used for encoding/decoding
/// ```text
/// record {
///   function : func (record {response : http_response; context : blob}) -> (http_response) query;
///   context : blob;
/// }
/// ```
#[derive(Clone, PartialEq, Debug, CandidType, Deserialize)]
pub struct TransformContext {
    /// Reference function with signature: `func (record {response : http_response; context : blob}) -> (http_response) query;`.
    pub function: TransformFunc,
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
}

/// Kibibyte or 1024 bytes.
const KIB: usize = 1_024;

/// Maximum number of HTTP headers in the request.
///
/// Described in <https://docs.internetcomputer.org/references/ic-interface-spec/management-canister/#ic-http_request>.
const HTTP_HEADERS_MAX_NUMBER: usize = 64;

/// Maximum size of all the HTTP headers in the request.
///
/// Described in <https://docs.internetcomputer.org/references/ic-interface-spec/management-canister/#ic-http_request>.
const HTTP_HEADERS_TOTAL_MAX_SIZE: usize = 48 * KIB;

/// Maximum size of a single HTTP header in the request.
///
/// Described in <https://docs.internetcomputer.org/references/ic-interface-spec/management-canister/#ic-http_request>.
const HTTP_HEADERS_ELEMENT_MAX_SIZE: usize = 16 * KIB; // name + value = 8KiB + 8KiB

/// Maximum length of the URL in the request.
///
/// Described in <https://docs.internetcomputer.org/references/ic-interface-spec/management-canister/#ic-http_request>.
pub const HTTP_URL_MAX_SIZE: usize = 8192;

/// Maximum size of the body in the request: that of an outcall made by a bounded-wait
/// call from a canister on the same subnet. Other outcalls get a lower limit when the
/// request is validated.
///
/// Described in <https://docs.internetcomputer.org/references/ic-interface-spec/management-canister/#ic-http_request>.
pub const HTTP_BODY_MAX_SIZE: usize = 4_000_000;

/// The numeric representation for the Legacy pricing version.
pub const PRICING_VERSION_LEGACY: u32 = 1;
/// The numeric representation for the Pay-As-You-Go pricing version.
pub const PRICING_VERSION_PAY_AS_YOU_GO: u32 = 2;

/// The default pricing version for HTTP outcalls.
///
/// If the field is missing, this is the version that will be assumed by the replica.
/// Described in <https://docs.internetcomputer.org/references/ic-interface-spec/management-canister/#ic-http_request>.
pub const DEFAULT_HTTP_OUTCALLS_PRICING_VERSION: u32 = PRICING_VERSION_LEGACY;

/// The pricing versions an HTTP outcall may select on a subnet where the
/// pay-as-you-go pricing model is *not* enabled.
///
/// If the pricing version provided in the request is not in this set, the request will use the default pricing version.
pub const ALLOWED_HTTP_OUTCALLS_PRICING_VERSIONS: &[u32] = &[PRICING_VERSION_LEGACY];

/// The pricing versions an HTTP outcall may select on a subnet where the
/// pay-as-you-go pricing model *is* enabled, i.e. one whose
/// `flexible_http_requests` feature flag is on.
pub const ALLOWED_HTTP_OUTCALLS_PRICING_VERSIONS_WITH_PAY_AS_YOU_GO: &[u32] =
    &[PRICING_VERSION_LEGACY, PRICING_VERSION_PAY_AS_YOU_GO];

/// HTTP headers bounded by total size.
pub type BoundedHttpHeaders = BoundedVec<
    HTTP_HEADERS_MAX_NUMBER,
    HTTP_HEADERS_TOTAL_MAX_SIZE,
    HTTP_HEADERS_ELEMENT_MAX_SIZE,
    HttpHeader,
>;

/// Struct used for encoding/decoding
/// ```text
/// record {
///   url : text;
///   max_response_bytes : opt nat64;
///   headers : vec http_header;
///   method : variant { get; head; post; put; delete; patch };
///   body : opt blob;
///   transform : opt record {
///     function : func (record {response : http_response; context : blob}) -> (http_response) query;
///     context : blob;
///   };
///   is_replicated : opt bool;
///   pricing_version : opt nat32;
/// }
/// ```
#[derive(Clone, PartialEq, Debug, CandidType, Deserialize)]
pub struct CanisterHttpRequestArgs {
    #[serde(deserialize_with = "deserialize_bounded_text::<_, HTTP_URL_MAX_SIZE>")]
    pub url: String,
    pub max_response_bytes: Option<u64>,
    pub headers: BoundedHttpHeaders,
    #[serde(deserialize_with = "deserialize_bounded_option_blob::<_, HTTP_BODY_MAX_SIZE>")]
    pub body: Option<Vec<u8>>,
    pub method: HttpMethod,
    pub transform: Option<TransformContext>,
    pub is_replicated: Option<bool>,
    pub pricing_version: Option<u32>,
}

impl Payload<'_> for CanisterHttpRequestArgs {}

impl CanisterHttpRequestArgs {
    /// Return the principal id of the canister that supports the transform function,
    /// or None if it was not specified.
    pub fn transform_principal(&self) -> Option<PrincipalId> {
        self.transform
            .as_ref()
            .map(|transform_context| PrincipalId::from(transform_context.function.0.principal))
    }
}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   url : text;
///   max_response_bytes : opt nat64;
///   headers : vec http_header;
///   method : variant { get; head; post };
///   body : opt blob;
///   transform : opt record {
///     function : func (record {response : http_response; context : blob}) -> (http_response) query;
///     context : blob;
///   };
///  replication: opt record {
///     min_responses: nat32;
///     max_responses: nat32;
///     total_requests: nat32;
///   };
/// }
/// ```s
#[derive(Clone, PartialEq, Debug, CandidType, Deserialize)]
pub struct FlexibleCanisterHttpRequestArgs {
    #[serde(deserialize_with = "deserialize_bounded_text::<_, HTTP_URL_MAX_SIZE>")]
    pub url: String,
    pub max_response_bytes: Option<u64>,
    pub headers: BoundedHttpHeaders,
    #[serde(deserialize_with = "deserialize_bounded_option_blob::<_, HTTP_BODY_MAX_SIZE>")]
    pub body: Option<Vec<u8>>,
    pub method: HttpMethod,
    pub transform: Option<TransformContext>,
    pub replication: Option<ReplicationCounts>,
}

impl Payload<'_> for FlexibleCanisterHttpRequestArgs {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///     min_responses: nat32;
///     max_responses: nat32;
///     total_requests: nat32;
///   };
/// ```
#[derive(Clone, PartialEq, Debug, Default, CandidType, Deserialize)]
pub struct ReplicationCounts {
    pub total_requests: u32,
    pub min_responses: u32,
    pub max_responses: u32,
}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   name : text;
///   value : text;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Hash, Debug, CandidType, Deserialize, Serialize)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

impl Payload<'_> for HttpHeader {}

impl DataSize for HttpHeader {
    fn data_size(&self) -> usize {
        self.name.data_size() + self.value.data_size()
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug, CandidType, Deserialize, Serialize)]
pub enum HttpMethod {
    #[serde(rename = "get")]
    GET,
    #[serde(rename = "post")]
    POST,
    #[serde(rename = "head")]
    HEAD,
    #[serde(rename = "put")]
    PUT,
    #[serde(rename = "delete")]
    DELETE,
    #[serde(rename = "patch")]
    PATCH,
}

/// Represents the response for a canister http request.
/// Struct used for encoding/decoding
/// ```text
/// record {
///   status : nat;
///   headers : vec http_header;
///   body : blob;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct CanisterHttpResponsePayload {
    pub status: u128,
    pub headers: BoundedHttpHeaders,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

impl Payload<'_> for CanisterHttpResponsePayload {}

/// The result type for the `flexible_http_request` management canister endpoint.
///
/// ```text
/// type flexible_http_request_result = variant {
///   ok: vec http_request_result;
///   err: flexible_http_request_err;
/// };
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub enum FlexibleHttpRequestResult {
    #[serde(rename = "ok")]
    Ok(Vec<CanisterHttpResponsePayload>),
    #[serde(rename = "err")]
    Err(FlexibleHttpRequestErr),
}

/// The error type returned by `flexible_http_request`.
///
/// ```text
/// type flexible_http_request_err = record {
///   global_error: opt variant { ... };
///   node_details : vec record { ... };
///   message: text;
/// };
/// ```
#[derive(Clone, Eq, PartialEq, Hash, Debug, CandidType, Deserialize, Serialize)]
pub struct FlexibleHttpRequestErr {
    pub global_error: Option<FlexibleHttpGlobalError>,
    pub node_details: Vec<FlexibleHttpNodeDetail>,
    pub message: String,
}

/// Why the flexible HTTP outcall failed globally.
#[derive(Clone, Eq, PartialEq, Hash, Debug, CandidType, Deserialize, Serialize)]
pub enum FlexibleHttpGlobalError {
    #[serde(rename = "timeout")]
    Timeout(candid::Reserved),
    #[serde(rename = "out_of_cycles")]
    OutOfCycles(candid::Reserved),
    #[serde(rename = "responses_too_large")]
    ResponsesTooLarge(candid::Reserved),
    #[serde(rename = "too_many_rejects")]
    TooManyRejects(candid::Reserved),
}

/// Per-node detail in a flexible HTTP outcall error.
///
/// ```text
/// record {
///   node_id: principal;
///   report: http_request_resource_report;
///   error: opt record { code: text; message: text };
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Hash, Debug, CandidType, Deserialize, Serialize)]
pub struct FlexibleHttpNodeDetail {
    pub node_id: candid::Principal,
    pub report: HttpRequestResourceReport,
    pub error: Option<FlexibleHttpNodeError>,
}

/// Per-node resource usage accounting for an HTTP outcall.
///
/// ```text
/// type http_request_resource_report = record {
///   raw_response_bytes: opt variant { used: nat64; exceeded: reserved };
///   http_roundtrip_time_ms: opt variant { used: nat64; exceeded: reserved };
///   transform_instructions: opt variant { used: nat64; exceeded: reserved };
///   transformed_response_bytes: opt variant { used: nat64; exceeded: reserved };
///   cycles: opt variant { used: nat; exceeded: reserved };
/// };
/// ```
#[derive(Clone, Eq, PartialEq, Hash, Debug, Default, CandidType, Deserialize, Serialize)]
pub struct HttpRequestResourceReport {
    pub raw_response_bytes: Option<ResourceUsage<u64>>,
    pub http_roundtrip_time_ms: Option<ResourceUsage<u64>>,
    pub transform_instructions: Option<ResourceUsage<u64>>,
    pub transformed_response_bytes: Option<ResourceUsage<u64>>,
    pub cycles: Option<ResourceUsage<candid::Nat>>,
}

/// Tracks whether a resource was used or exceeded its budget.
#[derive(Clone, Eq, PartialEq, Hash, Debug, CandidType, Deserialize, Serialize)]
pub enum ResourceUsage<T> {
    #[serde(rename = "used")]
    Used(T),
    #[serde(rename = "exceeded")]
    Exceeded(candid::Reserved),
}

/// Error details from a specific node during a flexible HTTP outcall.
#[derive(Clone, Eq, PartialEq, Hash, Debug, CandidType, Deserialize, Serialize)]
pub struct FlexibleHttpNodeError {
    pub code: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_error_types::{ErrorCode, UserError};

    #[test]
    fn test_http_headers_max_number() {
        // This test verifies the number of HTTP headers stays within the allowed limit.
        const THRESHOLD: usize = 64;
        for headers_count in (52..=76).step_by(2) {
            // Arrange.
            let header = HttpHeader {
                name: "name".to_string(),
                value: "value".to_string(),
            };
            let headers = BoundedHttpHeaders::new(vec![header; headers_count]);
            let args = CanisterHttpRequestArgs {
                url: "http://example.com".to_string(),
                max_response_bytes: None,
                headers,
                body: None,
                method: HttpMethod::GET,
                transform: None,
                is_replicated: None,
                pricing_version: None,
            };

            // Act.
            let result = CanisterHttpRequestArgs::decode(&args.encode());

            // Assert.
            if headers_count <= THRESHOLD {
                // Verify decoding without errors for allowed sizes.
                assert!(result.is_ok());
                assert_eq!(result.unwrap(), args);
            } else {
                // Verify decoding with errors for disallowed sizes.
                assert!(result.is_err());
                let error = result.unwrap_err();
                assert_eq!(error.code(), ErrorCode::InvalidManagementPayload);
                assert!(
                    error.description().contains(&format!(
                        "Deserialize error: The number of elements exceeds maximum allowed {THRESHOLD}"
                    )),
                    "Actual: {}",
                    error.description()
                );
            }
        }
    }

    #[test]
    fn test_http_headers_max_total_size() {
        // This test verifies the size of HTTP headers stays within the allowed limit.
        const THRESHOLD: usize = 48 * KIB;
        // Don't use fractional step size, it must not overlap with the threshold.
        let step_size = THRESHOLD / 20 + 1;
        assert_ne!(THRESHOLD % step_size, 0);
        for aimed_headers_total_size in (16 * KIB..=64 * KIB).step_by(step_size) {
            // Arrange.
            let header = HttpHeader {
                name: String::from_utf8(vec![b'x'; step_size]).unwrap(),
                value: String::new(),
            };
            let item_size = header.data_size();
            let headers_count = aimed_headers_total_size / item_size;
            let headers = BoundedHttpHeaders::new(vec![header; headers_count]);
            let actual_headers_total_size = headers.get().data_size();
            let args = CanisterHttpRequestArgs {
                url: "http://example.com".to_string(),
                max_response_bytes: None,
                headers,
                body: None,
                method: HttpMethod::GET,
                transform: None,
                is_replicated: None,
                pricing_version: None,
            };

            // Act.
            let result = CanisterHttpRequestArgs::decode(&args.encode());

            // Assert.
            if actual_headers_total_size <= THRESHOLD {
                // Verify decoding without errors for allowed sizes.
                assert!(result.is_ok());
                assert_eq!(result.unwrap(), args);
            } else {
                // Verify decoding with errors for disallowed sizes.
                assert!(result.is_err());
                let error = result.unwrap_err();
                assert_eq!(error.code(), ErrorCode::InvalidManagementPayload);
                assert!(
                    error.description().contains(&format!(
                        "Deserialize error: The total data size exceeds maximum allowed {THRESHOLD}"
                    )),
                    "Actual: {}",
                    error.description()
                );
            }
        }
    }

    #[test]
    fn test_http_headers_max_element_size() {
        // This test verifies the size of any single HTTP header in headers stays within the allowed limit.
        const THRESHOLD: usize = 16 * KIB;
        for single_header_size in (4 * KIB..=24 * KIB).step_by(2 * KIB) {
            // Arrange.
            let header = HttpHeader {
                name: String::from_utf8(vec![b'x'; single_header_size]).unwrap(),
                value: String::new(),
            };
            let headers = BoundedHttpHeaders::new(vec![header; 2]);
            let args = CanisterHttpRequestArgs {
                url: "http://example.com".to_string(),
                max_response_bytes: None,
                headers,
                body: None,
                method: HttpMethod::GET,
                transform: None,
                is_replicated: None,
                pricing_version: None,
            };

            // Act.
            let result = CanisterHttpRequestArgs::decode(&args.encode());

            // Assert.
            if single_header_size <= THRESHOLD {
                // Verify decoding without errors for allowed sizes.
                assert!(result.is_ok());
                assert_eq!(result.unwrap(), args);
            } else {
                // Verify decoding with errors for disallowed sizes.
                assert!(result.is_err());
                let error = result.unwrap_err();
                assert_eq!(error.code(), ErrorCode::InvalidManagementPayload);
                assert!(
                    error.description().contains(&format!(
                        "Deserialize error: The single element data size exceeds maximum allowed {THRESHOLD}"
                    )),
                    "Actual: {}",
                    error.description()
                );
            }
        }
    }

    fn http_request_payloads(url: String, body: Option<Vec<u8>>) -> [Vec<u8>; 2] {
        [
            CanisterHttpRequestArgs {
                url: url.clone(),
                max_response_bytes: None,
                headers: BoundedHttpHeaders::new(vec![]),
                body: body.clone(),
                method: HttpMethod::POST,
                transform: None,
                is_replicated: None,
                pricing_version: None,
            }
            .encode(),
            FlexibleCanisterHttpRequestArgs {
                url,
                max_response_bytes: None,
                headers: BoundedHttpHeaders::new(vec![]),
                body,
                method: HttpMethod::POST,
                transform: None,
                replication: None,
            }
            .encode(),
        ]
    }

    type UrlAndBody = (String, Option<Vec<u8>>);

    fn decode_http_request_url_and_body(
        payloads: [Vec<u8>; 2],
    ) -> [Result<UrlAndBody, UserError>; 2] {
        let [payload, flexible_payload] = payloads;
        [
            CanisterHttpRequestArgs::decode(&payload).map(|args| (args.url, args.body)),
            FlexibleCanisterHttpRequestArgs::decode(&flexible_payload)
                .map(|args| (args.url, args.body)),
        ]
    }

    #[test]
    fn test_http_url_and_body_within_max_size() {
        for (url, body) in [
            (String::new(), None),
            (String::new(), Some(vec![])),
            (
                "u".repeat(HTTP_URL_MAX_SIZE),
                Some(vec![1; HTTP_BODY_MAX_SIZE]),
            ),
        ] {
            let payloads = http_request_payloads(url.clone(), body.clone());
            for result in decode_http_request_url_and_body(payloads) {
                assert_eq!(result.unwrap(), (url.clone(), body.clone()));
            }
        }
    }

    #[test]
    fn test_http_url_and_body_exceeding_max_size() {
        for (url_size, body_size, expected) in [
            (
                HTTP_URL_MAX_SIZE + 1,
                0,
                format!(
                    "The text length {} exceeds maximum allowed {HTTP_URL_MAX_SIZE}",
                    HTTP_URL_MAX_SIZE + 1
                ),
            ),
            (
                0,
                HTTP_BODY_MAX_SIZE + 1,
                format!(
                    "The blob length {} exceeds maximum allowed {HTTP_BODY_MAX_SIZE}",
                    HTTP_BODY_MAX_SIZE + 1
                ),
            ),
        ] {
            let payloads = http_request_payloads("u".repeat(url_size), Some(vec![1; body_size]));
            for result in decode_http_request_url_and_body(payloads) {
                let error = result.unwrap_err();
                assert_eq!(error.code(), ErrorCode::InvalidManagementPayload);
                assert!(
                    error.description().contains(&expected),
                    "Actual: {}",
                    error.description()
                );
            }
        }
    }

    #[test]
    fn test_http_header_data_size() {
        let test_cases = vec![
            // name, value, expected_size
            ("", "", 0),
            ("a", "", 1),
            ("", "b", 1),
            ("a", "b", 2),
        ];
        for (name, value, expected_size) in test_cases {
            let header = HttpHeader {
                name: name.to_string(),
                value: value.to_string(),
            };
            assert_eq!(
                header.data_size(),
                expected_size,
                "Header size does not match for {header:?}"
            );
        }
    }
}
