//! The replicated state of an HTTP stream.
//!
//! See [`ic_types::canister_http::HttpStreamUpdate`] for how a stream's node
//! reports on it.
use ic_management_canister_types_private::{
    HttpHeader, HttpStreamFailure, HttpStreamHead, HttpStreamItem, HttpStreamStatus,
};
use ic_protobuf::{
    proxy::{ProxyDecodeError, try_from_option_field},
    state::system_metadata::v1 as pb_metadata,
    types::v1 as pb_types,
};
use ic_types::{
    CanisterId, NodeId, Time,
    canister_http::{
        CanisterHttpHeader, CanisterHttpMethod, HttpStreamId, HttpStreamRequest, head_bytes,
    },
    messages::CallbackId,
    node_id_into_protobuf, node_id_try_from_protobuf,
};
use ic_types_cycles::Cycles;
use std::{collections::VecDeque, sync::Arc};

/// An HTTP stream: one HTTP request and its response, made by `node`, with
/// the request body written into the outbox by the owner and the response read
/// from the inbox by the owner.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct HttpStream {
    pub owner: CanisterId,
    /// The owner's canister version when the stream was opened.
    pub owner_version: u64,
    /// The node that runs the stream's HTTP session.
    pub node: NodeId,
    pub request: Arc<HttpStreamRequest>,
    pub opened_at: Time,
    pub status: HttpStreamStatus,
    /// The response head and body bytes delivered but not yet read. Holds at
    /// most a head followed by one data item.
    inbox: VecDeque<HttpStreamItem>,
    /// The inbox bytes in use, see [`item_bytes`].
    inbox_bytes: u64,
    pub inbox_capacity: u64,
    /// The response body bytes delivered so far.
    pub received: u64,
    /// The request body bytes written but not yet reported as sent.
    outbox: VecDeque<u8>,
    pub outbox_capacity: u64,
    /// The request body bytes reported as sent so far.
    pub sent: u64,
    /// Whether the request body is complete, i.e. no more writes are accepted.
    pub body_complete: bool,
    /// The cycles that fund the stream's slots.
    pub budget: Cycles,
    /// The stream's open slot, if any.
    pub slot: Option<CallbackId>,
    /// Since when the stream has been waiting for its budget to fund a slot.
    pub unfunded_since: Option<Time>,
}

impl HttpStream {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        owner: CanisterId,
        owner_version: u64,
        node: NodeId,
        request: Arc<HttpStreamRequest>,
        opened_at: Time,
        inbox_capacity: u64,
        outbox_capacity: u64,
        body: Vec<u8>,
        body_complete: bool,
        budget: Cycles,
    ) -> Self {
        Self {
            owner,
            owner_version,
            node,
            request,
            opened_at,
            status: HttpStreamStatus::Connecting,
            inbox: VecDeque::new(),
            inbox_bytes: 0,
            inbox_capacity,
            received: 0,
            outbox: body.into(),
            outbox_capacity,
            sent: 0,
            body_complete,
            budget,
            slot: None,
            unfunded_since: None,
        }
    }

    /// Whether the exchange is still going on, i.e. neither ended nor failed.
    pub fn is_running(&self) -> bool {
        matches!(
            self.status,
            HttpStreamStatus::Connecting | HttpStreamStatus::Open
        )
    }

    /// Whether the stream got past opening: a response head arrived or request
    /// body bytes were reported as sent.
    pub fn made_progress(&self) -> bool {
        !matches!(self.status, HttpStreamStatus::Connecting) || self.sent > 0
    }

    pub fn inbox_bytes(&self) -> u64 {
        self.inbox_bytes
    }

    pub fn inbox_free(&self) -> u64 {
        self.inbox_capacity.saturating_sub(self.inbox_bytes)
    }

    pub fn inbox_is_empty(&self) -> bool {
        self.inbox.is_empty()
    }

    /// The request body bytes written but not yet reported as sent.
    pub fn outbox(&self) -> &VecDeque<u8> {
        &self.outbox
    }

    pub fn outbox_free(&self) -> u64 {
        self.outbox_capacity
            .saturating_sub(self.outbox.len() as u64)
    }

    /// The request body bytes written so far.
    pub fn written(&self) -> u64 {
        self.sent + self.outbox.len() as u64
    }

    /// The buffer bytes the stream reserves.
    pub fn reserved_bytes(&self) -> u64 {
        self.inbox_capacity + self.outbox_capacity
    }

    /// Appends `data` to the outbox. The caller checks that it fits.
    pub fn write(&mut self, data: &[u8]) {
        self.outbox.extend(data);
    }

    /// Records that the request body was sent up to `sent` bytes, dropping
    /// those bytes from the outbox. The caller checks that `sent` lies between
    /// `self.sent` and `self.written()`.
    pub fn acknowledge_sent(&mut self, sent: u64) {
        let newly_sent = sent.saturating_sub(self.sent) as usize;
        self.outbox.drain(..newly_sent.min(self.outbox.len()));
        self.sent = self.sent.max(sent);
    }

    /// Appends the response head to the inbox.
    pub fn push_head(&mut self, head: HttpStreamHead) {
        self.inbox_bytes += head_bytes(&head);
        self.inbox.push_back(HttpStreamItem::Head(head));
    }

    /// Appends response body bytes to the inbox.
    pub fn push_data(&mut self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        self.inbox_bytes += data.len() as u64;
        self.received += data.len() as u64;
        match self.inbox.back_mut() {
            Some(HttpStreamItem::Data(buffered)) => buffered.extend(data),
            _ => self.inbox.push_back(HttpStreamItem::Data(data)),
        }
    }

    /// Removes and returns inbox items, oldest first, with at most `max_bytes`
    /// bytes of data. A head is always returned once it is next.
    pub fn read(&mut self, max_bytes: u64) -> Vec<HttpStreamItem> {
        let mut items = Vec::new();
        let mut data_budget = max_bytes;
        loop {
            let chunk = match self.inbox.front_mut() {
                None => break,
                Some(HttpStreamItem::Head(_)) => {
                    let head = self.inbox.pop_front().expect("the front item exists");
                    self.inbox_bytes -= item_bytes(&head);
                    items.push(head);
                    continue;
                }
                Some(HttpStreamItem::Data(_)) if data_budget == 0 => break,
                Some(HttpStreamItem::Data(data)) if data_budget < data.len() as u64 => {
                    let rest = data.split_off(data_budget as usize);
                    std::mem::replace(data, rest)
                }
                Some(HttpStreamItem::Data(_)) => match self.inbox.pop_front() {
                    Some(HttpStreamItem::Data(data)) => data,
                    _ => unreachable!("the front item is data"),
                },
            };
            self.inbox_bytes -= chunk.len() as u64;
            data_budget -= chunk.len() as u64;
            items.push(HttpStreamItem::Data(chunk));
        }
        items
    }
}

/// The inbox bytes an item takes: the header names and values of a head, the
/// bytes of data.
pub fn item_bytes(item: &HttpStreamItem) -> u64 {
    match item {
        HttpStreamItem::Head(head) => head_bytes(head),
        HttpStreamItem::Data(data) => data.len() as u64,
    }
}

fn headers_to_proto(headers: &[HttpHeader]) -> Vec<pb_metadata::HttpHeader> {
    headers
        .iter()
        .map(|header| pb_metadata::HttpHeader {
            name: header.name.clone(),
            value: header.value.clone(),
        })
        .collect()
}

fn headers_from_proto(headers: Vec<pb_metadata::HttpHeader>) -> Vec<HttpHeader> {
    headers
        .into_iter()
        .map(|header| HttpHeader {
            name: header.name,
            value: header.value,
        })
        .collect()
}

impl HttpStream {
    pub fn to_proto(&self, id: HttpStreamId) -> pb_metadata::HttpStream {
        use pb_metadata::{http_stream_item::Item, http_stream_status::Status};
        let stream = self;
        let status = match &stream.status {
            HttpStreamStatus::Connecting => Status::Connecting(()),
            HttpStreamStatus::Open => Status::Open(()),
            HttpStreamStatus::Ended => Status::Ended(()),
            HttpStreamStatus::Failed(failure) => Status::Failed(pb_metadata::HttpStreamFailure {
                code: failure.code,
                message: failure.message.clone(),
            }),
        };
        pb_metadata::HttpStream {
            id: id.get(),
            owner: Some(pb_types::CanisterId::from(stream.owner)),
            owner_version: stream.owner_version,
            node: Some(node_id_into_protobuf(stream.node)),
            url: stream.request.url.clone(),
            http_method: pb_metadata::HttpMethod::from(&stream.request.method).into(),
            headers: stream
                .request
                .headers
                .iter()
                .map(|header| pb_metadata::HttpHeader {
                    name: header.name.clone(),
                    value: header.value.clone(),
                })
                .collect(),
            opened_at_nanos: stream.opened_at.as_nanos_since_unix_epoch(),
            status: Some(pb_metadata::HttpStreamStatus {
                status: Some(status),
            }),
            inbox: stream
                .inbox
                .iter()
                .map(|item| pb_metadata::HttpStreamItem {
                    item: Some(match item {
                        HttpStreamItem::Head(head) => Item::Head(pb_metadata::HttpStreamHead {
                            status: head.status.into(),
                            headers: headers_to_proto(&head.headers),
                        }),
                        HttpStreamItem::Data(data) => Item::Data(data.clone()),
                    }),
                })
                .collect(),
            inbox_capacity: stream.inbox_capacity,
            received: stream.received,
            outbox: stream.outbox.iter().copied().collect(),
            outbox_capacity: stream.outbox_capacity,
            sent: stream.sent,
            body_complete: stream.body_complete,
            budget: Some(stream.budget.into()),
            slot: stream.slot.map(|slot| slot.get()),
            unfunded_since_nanos: stream
                .unfunded_since
                .map(|time| time.as_nanos_since_unix_epoch()),
        }
    }
}

impl HttpStream {
    pub fn from_proto(
        stream: pb_metadata::HttpStream,
    ) -> Result<(HttpStreamId, HttpStream), ProxyDecodeError> {
        use pb_metadata::{http_stream_item::Item, http_stream_status::Status};
        let owner = CanisterId::try_from(
            stream
                .owner
                .ok_or(ProxyDecodeError::MissingField("HttpStream::owner"))?,
        )?;
        let node = node_id_try_from_protobuf(
            stream
                .node
                .ok_or(ProxyDecodeError::MissingField("HttpStream::node"))?,
        )?;
        let method = pb_metadata::HttpMethod::try_from(stream.http_method).map_err(|_| {
            ProxyDecodeError::ValueOutOfRange {
                typ: "HttpStream::http_method",
                err: format!("{} is not a valid HttpMethod", stream.http_method),
            }
        })?;
        let status = match stream.status.and_then(|status| status.status) {
            Some(Status::Connecting(())) => HttpStreamStatus::Connecting,
            Some(Status::Open(())) => HttpStreamStatus::Open,
            Some(Status::Ended(())) => HttpStreamStatus::Ended,
            Some(Status::Failed(failure)) => HttpStreamStatus::Failed(HttpStreamFailure {
                code: failure.code,
                message: failure.message,
            }),
            None => return Err(ProxyDecodeError::MissingField("HttpStream::status")),
        };
        let mut inbox = VecDeque::new();
        for item in stream.inbox {
            inbox.push_back(
                match item
                    .item
                    .ok_or(ProxyDecodeError::MissingField("HttpStreamItem::item"))?
                {
                    Item::Head(head) => HttpStreamItem::Head(HttpStreamHead {
                        status: u16::try_from(head.status).map_err(|err| {
                            ProxyDecodeError::ValueOutOfRange {
                                typ: "HttpStreamHead::status",
                                err: err.to_string(),
                            }
                        })?,
                        headers: headers_from_proto(head.headers),
                    }),
                    Item::Data(data) => HttpStreamItem::Data(data),
                },
            );
        }
        let inbox_bytes = inbox.iter().map(item_bytes).sum();
        let budget: Cycles = try_from_option_field(stream.budget, "HttpStream::budget")?;
        Ok((
            HttpStreamId::from(stream.id),
            HttpStream {
                owner,
                owner_version: stream.owner_version,
                node,
                request: Arc::new(HttpStreamRequest {
                    url: stream.url,
                    method: CanisterHttpMethod::try_from(method)?,
                    headers: Arc::new(
                        stream
                            .headers
                            .into_iter()
                            .map(|header| CanisterHttpHeader {
                                name: header.name,
                                value: header.value,
                            })
                            .collect(),
                    ),
                }),
                opened_at: Time::from_nanos_since_unix_epoch(stream.opened_at_nanos),
                status,
                inbox,
                inbox_bytes,
                inbox_capacity: stream.inbox_capacity,
                received: stream.received,
                outbox: stream.outbox.into(),
                outbox_capacity: stream.outbox_capacity,
                sent: stream.sent,
                body_complete: stream.body_complete,
                budget,
                slot: stream.slot.map(CallbackId::from),
                unfunded_since: stream
                    .unfunded_since_nanos
                    .map(Time::from_nanos_since_unix_epoch),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_test_utilities_types::ids::{canister_test_id, node_test_id};

    fn stream() -> HttpStream {
        HttpStream::new(
            canister_test_id(1),
            5,
            node_test_id(2),
            Arc::new(HttpStreamRequest {
                url: "https://example.com".to_string(),
                method: CanisterHttpMethod::POST,
                headers: Arc::new(vec![CanisterHttpHeader {
                    name: "a".to_string(),
                    value: "b".to_string(),
                }]),
            }),
            Time::from_nanos_since_unix_epoch(7),
            100,
            50,
            b"hello".to_vec(),
            false,
            Cycles::new(1_000),
        )
    }

    fn head() -> HttpStreamHead {
        HttpStreamHead {
            status: 200,
            headers: vec![HttpHeader {
                name: "content-type".to_string(),
                value: "text/plain".to_string(),
            }],
        }
    }

    #[test]
    fn inbox_accounting() {
        let mut stream = stream();
        stream.push_head(head());
        stream.push_data(b"abc".to_vec());
        stream.push_data(b"defg".to_vec());
        assert_eq!(stream.inbox_bytes(), 22 + 7);
        assert_eq!(stream.inbox_free(), 100 - 29);
        assert_eq!(stream.received, 7);

        assert_eq!(
            stream.read(2),
            vec![
                HttpStreamItem::Head(head()),
                HttpStreamItem::Data(b"ab".to_vec())
            ]
        );
        assert_eq!(stream.inbox_bytes(), 5);
        assert_eq!(stream.read(0), vec![]);
        assert_eq!(
            stream.read(u64::MAX),
            vec![HttpStreamItem::Data(b"cdefg".to_vec())]
        );
        assert_eq!(stream.inbox_bytes(), 0);
        assert!(stream.inbox_is_empty());
    }

    #[test]
    fn outbox_accounting() {
        let mut stream = stream();
        stream.write(b" world");
        assert_eq!(stream.written(), 11);
        assert_eq!(stream.outbox_free(), 50 - 11);
        stream.acknowledge_sent(6);
        assert_eq!(stream.sent, 6);
        assert_eq!(
            stream.outbox().iter().copied().collect::<Vec<_>>(),
            b"world"
        );
        assert_eq!(stream.written(), 11);
    }

    #[test]
    fn proto_round_trip() {
        let mut stream = stream();
        stream.push_head(head());
        stream.push_data(b"abc".to_vec());
        stream.status = HttpStreamStatus::Failed(HttpStreamFailure {
            code: 2,
            message: "reset".to_string(),
        });
        stream.slot = Some(CallbackId::from(9));
        stream.unfunded_since = Some(Time::from_nanos_since_unix_epoch(11));
        let id = HttpStreamId::from(3);

        let (decoded_id, decoded) = HttpStream::from_proto(stream.to_proto(id)).unwrap();
        assert_eq!(decoded_id, id);
        assert_eq!(decoded, stream);
    }
}
