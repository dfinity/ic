//! Types for HTTP streams.
//!
//! An HTTP stream is one HTTP request and its response, made by the node that
//! the stream was assigned to, with both bodies streamed. The request body is
//! written into the stream's outbox in the replicated state and the response is
//! read from its inbox.
//!
//! The node reports on the stream through consensus in [`HttpStreamUpdate`]s.
//! Each update answers a *slot*: a [`CanisterHttpRequestContext`] of kind
//! [`CanisterHttpContextKind::StreamSlot`] that execution opens for the stream.
//! A slot goes through the same machinery as a non-replicated outcall (shares,
//! payload, timeout and payment receipt), but its answer is applied to the
//! stream instead of being delivered to a canister.
//!
//! [`CanisterHttpRequestContext`]: super::CanisterHttpRequestContext
//! [`CanisterHttpContextKind::StreamSlot`]: super::CanisterHttpContextKind::StreamSlot
use super::{CanisterHttpHeader, CanisterHttpMethod};
use candid::{CandidType, Decode, Encode};
use ic_management_canister_types_private::{HttpStreamHead, decoder_config};
use phantom_newtype::Id;
use serde::Deserialize;
use std::{sync::Arc, time::Duration};

pub struct HttpStreamIdTag;
/// Identifies an HTTP stream on its subnet.
pub type HttpStreamId = Id<HttpStreamIdTag, u64>;

/// How long a slot may stay unanswered before it times out. An empty update
/// keeps the slot of a quiet stream from timing out.
pub const HTTP_STREAM_SLOT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The most open HTTP streams a subnet can have.
pub const MAX_HTTP_STREAMS_PER_SUBNET: usize = 1_000;

/// The most bytes of response header names and values a stream accepts.
pub const MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES: u64 = 48 * 1024;

/// What the node running a stream reports about it in answer to one slot.
///
/// Every part can be repeated safely: a head is taken only once, data that was
/// received before is skipped, and `sent` and `end` are states, not increments.
/// So the node can report again what an update whose slot timed out carried.
#[derive(Clone, Eq, PartialEq, Debug, Default, CandidType, Deserialize)]
pub struct HttpStreamUpdate {
    /// The response head.
    pub head: Option<HttpStreamHead>,
    /// The offset of `data` in the response body.
    pub offset: u64,
    /// Response body bytes, starting at `offset`.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    /// The number of request body bytes sent so far, counted from the start of
    /// the body.
    pub sent: u64,
    /// Whether the server finished the response with `data`.
    pub end: bool,
}

impl HttpStreamUpdate {
    pub fn encode(&self) -> Vec<u8> {
        Encode!(self).expect("encoding an HTTP stream update cannot fail")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        Decode!([decoder_config()]; bytes, Self).map_err(|err| err.to_string())
    }

    /// The number of inbox bytes the update takes: the head's header names
    /// and values plus the data.
    pub fn inbox_bytes(&self) -> u64 {
        self.head.as_ref().map_or(0, head_bytes) + self.data.len() as u64
    }
}

/// The number of inbox bytes a response head takes: its header names and
/// values.
pub fn head_bytes(head: &HttpStreamHead) -> u64 {
    head.headers
        .iter()
        .map(|header| (header.name.len() + header.value.len()) as u64)
        .sum()
}

/// The request of an HTTP stream, without its body.
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct HttpStreamRequest {
    pub url: String,
    pub method: CanisterHttpMethod,
    pub headers: Arc<Vec<CanisterHttpHeader>>,
}

/// What the HTTP outcalls client needs to know about a stream that this node
/// runs, as of the latest replicated state.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct HttpStreamSync {
    pub id: HttpStreamId,
    pub request: Arc<HttpStreamRequest>,
    /// Whether the stream got past opening: a response head arrived or
    /// request body bytes were reported as sent. A node that lost such a
    /// stream's session cannot resume it.
    pub made_progress: bool,
    /// Whether the state has the response head.
    pub head_received: bool,
    /// The response body bytes the state has.
    pub received: u64,
    /// The request body bytes the state has as sent.
    pub sent: u64,
    /// Request body bytes that were not handed over before, starting at
    /// `outbox_offset` bytes into the body.
    pub outbox: Vec<u8>,
    pub outbox_offset: u64,
    /// Whether the request body ends with `outbox`.
    pub body_complete: bool,
    pub inbox_capacity: u64,
    pub inbox_free: u64,
    /// The SOCKS proxies to try if connecting directly fails.
    pub socks_proxy_addrs: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_management_canister_types_private::HttpHeader;

    #[test]
    fn update_round_trip() {
        let update = HttpStreamUpdate {
            head: Some(HttpStreamHead {
                status: 200,
                headers: vec![HttpHeader {
                    name: "content-type".to_string(),
                    value: "text/event-stream".to_string(),
                }],
            }),
            offset: 3,
            data: b"data: 1\n\n".to_vec(),
            sent: 12,
            end: false,
        };
        assert_eq!(
            HttpStreamUpdate::decode(&update.encode()),
            Ok(update.clone())
        );
        assert_eq!(update.inbox_bytes(), 12 + 17 + 9);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(HttpStreamUpdate::decode(b"not candid").is_err());
    }
}
