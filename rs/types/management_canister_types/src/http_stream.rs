//! Payloads of the HTTP stream methods of the management canister:
//! `http_stream_open`, `http_stream_read`, `http_stream_write`,
//! `http_stream_close` and `http_stream_list`.
use crate::PayloadCandid;
use crate::bounded_bytes::{
    deserialize_bounded_blob, deserialize_bounded_option_blob, deserialize_bounded_text,
};
use crate::http::{BoundedHttpHeaders, HTTP_URL_MAX_SIZE, HttpHeader, HttpMethod};
use candid::{CandidType, Deserialize};
use serde::Serialize;

/// Maximum number of request body bytes a single `http_stream_open` or
/// `http_stream_write` call can carry.
pub const HTTP_STREAM_WRITE_MAX_SIZE: usize = 10 * 1024 * 1024;

/// Maximum size of the tag of a stream.
pub const HTTP_STREAM_TAG_MAX_SIZE: usize = 64;

/// Struct used for encoding/decoding
/// ```text
/// record {
///   url : text;
///   method : variant { get; head; post; put; delete; patch };
///   headers : vec http_header;
///   body : opt blob;
///   body_complete : bool;
///   inbox_capacity : opt nat64;
///   outbox_capacity : opt nat64;
///   tag : opt blob;
/// }
/// ```
#[derive(Clone, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamOpenArgs {
    #[serde(deserialize_with = "deserialize_bounded_text::<_, HTTP_URL_MAX_SIZE>")]
    pub url: String,
    pub method: HttpMethod,
    pub headers: BoundedHttpHeaders,
    /// The first request body bytes.
    #[serde(deserialize_with = "deserialize_bounded_option_blob::<_, HTTP_STREAM_WRITE_MAX_SIZE>")]
    pub body: Option<Vec<u8>>,
    /// Whether `body` is the whole request body, i.e. no writes follow.
    pub body_complete: bool,
    pub inbox_capacity: Option<u64>,
    pub outbox_capacity: Option<u64>,
    /// Names the stream among the caller's streams: an `http_stream_open` with
    /// a tag that one of them has, e.g. a retry, returns that stream.
    /// `http_stream_list` returns the tags too.
    #[serde(deserialize_with = "deserialize_bounded_option_blob::<_, HTTP_STREAM_TAG_MAX_SIZE>")]
    pub tag: Option<Vec<u8>>,
}

impl PayloadCandid<'_> for HttpStreamOpenArgs {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   stream : nat64;
/// }
/// ```
#[derive(Clone, Copy, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamArgs {
    pub stream: u64,
}

impl PayloadCandid<'_> for HttpStreamArgs {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   stream : nat64;
///   ack : nat64;
///   max_bytes : opt nat64;
/// }
/// ```
#[derive(Clone, Copy, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamReadArgs {
    pub stream: u64,
    /// The response body bytes the caller has consumed so far.
    pub ack: u64,
    /// The most data bytes to return.
    pub max_bytes: Option<u64>,
}

impl PayloadCandid<'_> for HttpStreamReadArgs {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   stream : nat64;
///   offset : nat64;
///   data : blob;
///   complete : bool;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamWriteArgs {
    pub stream: u64,
    /// The request body bytes the caller had written before this call.
    pub offset: u64,
    #[serde(deserialize_with = "deserialize_bounded_blob::<_, HTTP_STREAM_WRITE_MAX_SIZE>")]
    pub data: Vec<u8>,
    /// Whether `data` ends the request body.
    pub complete: bool,
}

impl PayloadCandid<'_> for HttpStreamWriteArgs {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   status : nat16;
///   headers : vec http_header;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize, Serialize)]
pub struct HttpStreamHead {
    pub status: u16,
    pub headers: Vec<HttpHeader>,
}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   code : nat32;
///   message : text;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize, Serialize)]
pub struct HttpStreamFailure {
    /// The reject code of the failure, as in a reject response.
    pub code: u32,
    pub message: String,
}

/// Struct used for encoding/decoding
/// ```text
/// variant {
///   connecting;
///   open;
///   ended;
///   failed : record { code : nat32; message : text };
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize, Serialize)]
pub enum HttpStreamStatus {
    /// No response head yet.
    #[serde(rename = "connecting")]
    Connecting,
    /// Response head received, body in progress.
    #[serde(rename = "open")]
    Open,
    /// The server finished the response.
    #[serde(rename = "ended")]
    Ended,
    #[serde(rename = "failed")]
    Failed(HttpStreamFailure),
}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   status : http_stream_status;
///   received : nat64;
///   written : nat64;
///   outbox_free : nat64;
///   budget : nat;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamInfo {
    pub status: HttpStreamStatus,
    /// The response body bytes delivered so far.
    pub received: u64,
    /// The request body bytes accepted so far.
    pub written: u64,
    /// The bytes a write can take now.
    pub outbox_free: u64,
    /// The cycles left in the stream's budget.
    pub budget: candid::Nat,
}

impl PayloadCandid<'_> for HttpStreamInfo {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   stream : nat64;
/// }
/// ```
#[derive(Clone, Copy, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamOpenResult {
    pub stream: u64,
}

impl PayloadCandid<'_> for HttpStreamOpenResult {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   head : opt http_stream_head;
///   offset : nat64;
///   data : blob;
///   info : http_stream_info;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamReadResult {
    /// The response head, once it has arrived, in the replies to reads with an
    /// `ack` of 0.
    pub head: Option<HttpStreamHead>,
    /// The offset of `data` in the response body.
    pub offset: u64,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub info: HttpStreamInfo,
}

impl PayloadCandid<'_> for HttpStreamReadResult {}

/// Struct used for encoding/decoding
/// ```text
/// record {
///   stream : nat64;
///   tag : opt blob;
///   status : http_stream_status;
/// }
/// ```
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
pub struct HttpStreamListEntry {
    pub stream: u64,
    pub tag: Option<Vec<u8>>,
    pub status: HttpStreamStatus,
}

/// The reply of `http_stream_list`: `vec http_stream_list_entry`.
#[derive(Clone, Eq, PartialEq, Debug, CandidType, Deserialize)]
#[serde(transparent)]
pub struct HttpStreamListResult(pub Vec<HttpStreamListEntry>);

impl PayloadCandid<'_> for HttpStreamListResult {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Payload;

    #[test]
    fn open_args_round_trip() {
        let args = HttpStreamOpenArgs {
            url: "https://example.com/events".to_string(),
            method: HttpMethod::POST,
            headers: BoundedHttpHeaders::new(vec![HttpHeader {
                name: "accept".to_string(),
                value: "text/event-stream".to_string(),
            }]),
            body: Some(b"{}".to_vec()),
            body_complete: false,
            inbox_capacity: Some(1 << 20),
            outbox_capacity: None,
            tag: Some(b"job 7".to_vec()),
        };
        assert_eq!(HttpStreamOpenArgs::decode(&args.encode()).unwrap(), args);
    }

    #[test]
    fn open_args_reject_oversized_tag() {
        let args = HttpStreamOpenArgs {
            url: "https://example.com".to_string(),
            method: HttpMethod::GET,
            headers: BoundedHttpHeaders::new(vec![]),
            body: None,
            body_complete: true,
            inbox_capacity: None,
            outbox_capacity: None,
            tag: Some(vec![0; HTTP_STREAM_TAG_MAX_SIZE + 1]),
        };
        assert!(HttpStreamOpenArgs::decode(&args.encode()).is_err());
    }

    #[test]
    fn read_result_round_trip() {
        let result = HttpStreamReadResult {
            head: Some(HttpStreamHead {
                status: 200,
                headers: vec![],
            }),
            offset: 12,
            data: b"data: hello\n\n".to_vec(),
            info: HttpStreamInfo {
                status: HttpStreamStatus::Failed(HttpStreamFailure {
                    code: 2,
                    message: "connection reset".to_string(),
                }),
                received: 26,
                written: 3,
                outbox_free: 7,
                budget: candid::Nat::from(1_000_000_u64),
            },
        };
        assert_eq!(
            HttpStreamReadResult::decode(&result.encode()).unwrap(),
            result
        );
    }

    #[test]
    fn list_result_is_a_vector() {
        let result = HttpStreamListResult(vec![HttpStreamListEntry {
            stream: 1,
            tag: None,
            status: HttpStreamStatus::Ended,
        }]);
        let decoded: Vec<HttpStreamListEntry> = candid::decode_one(&result.encode()).unwrap();
        assert_eq!(decoded, result.0);
    }

    #[test]
    fn write_args_reject_oversized_data() {
        let args = HttpStreamWriteArgs {
            stream: 1,
            offset: 0,
            data: vec![0; HTTP_STREAM_WRITE_MAX_SIZE + 1],
            complete: true,
        };
        assert!(HttpStreamWriteArgs::decode(&args.encode()).is_err());
    }
}
