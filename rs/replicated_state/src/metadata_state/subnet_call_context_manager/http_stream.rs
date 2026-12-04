//! The replicated state of an HTTP stream.
//!
//! See [`ic_types::canister_http::HttpStreamUpdate`] for how a stream's node
//! reports on it.
use bytes::Bytes;
use ic_management_canister_types_private::{
    HttpHeader, HttpStreamFailure, HttpStreamHead, HttpStreamStatus,
};
use ic_protobuf::{
    proxy::{ProxyDecodeError, try_from_option_field},
    state::system_metadata::v1 as pb_metadata,
    types::v1 as pb_types,
};
use ic_types::{
    CanisterId, NodeId, Time,
    canister_http::{
        CanisterHttpHeader, CanisterHttpMethod, HttpStreamId, HttpStreamRequest, HttpStreamUpdate,
        MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES, head_bytes,
    },
    messages::CallbackId,
    node_id_into_protobuf, node_id_try_from_protobuf,
};
use ic_types_cycles::Cycles;
use std::{collections::VecDeque, sync::Arc};

/// An HTTP stream: one HTTP request and its response, made by `node`, with
/// the request body written into the outbox by the owner and the response read
/// from the inbox by the owner.
///
/// The head and the buffers are reference-counted, so that copies of the state
/// share them.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct HttpStream {
    pub owner: CanisterId,
    /// How many changes the owner's canister history had recorded when the
    /// stream was opened.
    pub owner_changes: u64,
    /// Chosen by the owner at open.
    pub tag: Option<Vec<u8>>,
    /// The node that runs the stream's HTTP session.
    pub node: NodeId,
    pub request: Arc<HttpStreamRequest>,
    pub opened_at: Time,
    pub status: HttpStreamStatus,
    /// The response head, once received. It takes inbox space for the
    /// lifetime of the stream.
    head: Option<Arc<HttpStreamHead>>,
    /// Response body bytes received but not yet acknowledged, starting at
    /// body offset `acknowledged`.
    inbox: VecDeque<Bytes>,
    acknowledged: u64,
    received: u64,
    pub inbox_capacity: u64,
    /// Request body bytes written but not yet reported as sent, starting at
    /// body offset `sent`.
    outbox: VecDeque<Bytes>,
    sent: u64,
    written: u64,
    pub outbox_capacity: u64,
    /// Whether the request body is complete, i.e. no more data is accepted.
    pub body_complete: bool,
    /// The cycles that fund the stream's slots.
    pub budget: Cycles,
    /// The stream's open slot, if any.
    pub slot: Option<CallbackId>,
    /// How many slots in a row timed out.
    pub slot_timeouts: u32,
    /// When the owner last read or wrote.
    pub last_owner_call: Time,
    /// Since when the stream has been waiting for its budget to fund a slot.
    pub unfunded_since: Option<Time>,
    /// Until when the stream paid for the buffer bytes it reserves.
    pub fees_paid_until: Time,
    /// When the stream ended or failed.
    pub finished_at: Option<Time>,
}

/// Why a write was not accepted.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum WriteError {
    /// The write starts after the end of the body written so far.
    Gap { written: u64 },
    /// The body was completed before.
    Complete,
    /// The stream ended or failed.
    Finished,
    /// The new bytes do not fit into the outbox.
    Full { free: u64 },
}

/// The most bytes a chunk of a buffer holds. Each chunk has an allocation of
/// its own, so a partly consumed chunk keeps at most this many bytes alive.
/// Bytes appended to a buffer are merged into its last chunk while that chunk
/// stays within this size, so any two neighboring chunks hold more than this
/// together, which bounds the number of chunks a buffer has.
const CHUNK_BYTES: usize = 64 * 1024;

/// Appends `data` to `buffer` in chunks of at most [`CHUNK_BYTES`], filling up
/// the last chunk first.
fn append(buffer: &mut VecDeque<Bytes>, mut data: &[u8]) {
    if let Some(last) = buffer.back_mut()
        && last.len() < CHUNK_BYTES
        && !data.is_empty()
    {
        let take = (CHUNK_BYTES - last.len()).min(data.len());
        let mut merged = Vec::with_capacity(last.len() + take);
        merged.extend_from_slice(last);
        merged.extend_from_slice(&data[..take]);
        *last = Bytes::from(merged);
        data = &data[take..];
    }
    for piece in data.chunks(CHUNK_BYTES) {
        buffer.push_back(Bytes::copy_from_slice(piece));
    }
}

impl HttpStream {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        owner: CanisterId,
        owner_changes: u64,
        tag: Option<Vec<u8>>,
        node: NodeId,
        request: Arc<HttpStreamRequest>,
        opened_at: Time,
        inbox_capacity: u64,
        outbox_capacity: u64,
        body: Vec<u8>,
        body_complete: bool,
        budget: Cycles,
    ) -> Self {
        let written = body.len() as u64;
        let mut outbox = VecDeque::new();
        append(&mut outbox, &body);
        Self {
            owner,
            owner_changes,
            tag,
            node,
            request,
            opened_at,
            status: HttpStreamStatus::Connecting,
            head: None,
            inbox: VecDeque::new(),
            acknowledged: 0,
            received: 0,
            inbox_capacity,
            outbox,
            sent: 0,
            written,
            outbox_capacity,
            body_complete,
            budget,
            slot: None,
            slot_timeouts: 0,
            last_owner_call: opened_at,
            unfunded_since: None,
            fees_paid_until: opened_at,
            finished_at: None,
        }
    }

    /// Whether the exchange is still going on, i.e. neither ended nor failed.
    pub fn is_running(&self) -> bool {
        matches!(
            self.status,
            HttpStreamStatus::Connecting | HttpStreamStatus::Open
        )
    }

    /// Ends or fails the stream at `time`.
    pub fn finish(&mut self, status: HttpStreamStatus, time: Time) {
        self.status = status;
        self.finished_at = Some(time);
        self.unfunded_since = None;
    }

    pub fn head(&self) -> Option<&HttpStreamHead> {
        self.head.as_deref()
    }

    /// The response body bytes delivered so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// The response body bytes the owner acknowledged.
    pub fn acknowledged(&self) -> u64 {
        self.acknowledged
    }

    /// The request body bytes reported as sent.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// The request body bytes written so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// The inbox bytes in use: the head and the unacknowledged data.
    pub fn inbox_bytes(&self) -> u64 {
        self.head().map_or(0, head_bytes) + (self.received - self.acknowledged)
    }

    pub fn inbox_free(&self) -> u64 {
        self.inbox_capacity.saturating_sub(self.inbox_bytes())
    }

    pub fn outbox_free(&self) -> u64 {
        self.outbox_capacity
            .saturating_sub(self.written - self.sent)
    }

    /// The request body bytes written but not yet reported as sent, starting
    /// at body offset [`Self::sent`].
    pub fn outbox(&self) -> impl Iterator<Item = &Bytes> {
        self.outbox.iter()
    }

    /// The buffer bytes the stream reserves. A running stream reserves its
    /// inbox capacity and its outbox capacity, or only the request bytes it
    /// holds once the request body is complete. A finished stream reserves
    /// only the bytes it holds.
    pub fn reserved_bytes(&self) -> u64 {
        let outbox_bytes = self.written - self.sent;
        if !self.is_running() {
            self.inbox_bytes() + outbox_bytes
        } else if self.body_complete {
            self.inbox_capacity + outbox_bytes
        } else {
            self.inbox_capacity + self.outbox_capacity
        }
    }

    /// Drops the response head and all buffered bytes.
    pub fn drop_buffers(&mut self) {
        self.head = None;
        self.inbox.clear();
        self.acknowledged = self.received;
        self.outbox.clear();
        self.sent = self.written;
    }

    /// Whether the owner acknowledged everything that was received.
    pub fn all_acknowledged(&self) -> bool {
        self.acknowledged == self.received
    }

    /// Drops the inbox data below body offset `ack` and returns the data from
    /// there on, at most `max_bytes`, with its offset. An `ack` beyond the data
    /// received is an error that returns the bytes received.
    pub fn read(&mut self, ack: u64, max_bytes: u64) -> Result<(u64, Vec<u8>), u64> {
        if ack > self.received {
            return Err(self.received);
        }
        let mut drop = ack.saturating_sub(self.acknowledged);
        while drop > 0 {
            let front = self.inbox.front_mut().expect("received bytes are buffered");
            if drop >= front.len() as u64 {
                drop -= front.len() as u64;
                self.inbox.pop_front();
            } else {
                *front = front.slice(drop as usize..);
                drop = 0;
            }
        }
        self.acknowledged = self.acknowledged.max(ack);
        let mut data = Vec::new();
        for chunk in &self.inbox {
            let take = (max_bytes.saturating_sub(data.len() as u64) as usize).min(chunk.len());
            data.extend_from_slice(&chunk[..take]);
            if data.len() as u64 >= max_bytes {
                break;
            }
        }
        Ok((self.acknowledged, data))
    }

    /// Accepts `data` written at body offset `offset`: bytes past the end of
    /// the body written so far are appended if they fit, and bytes already
    /// written are taken as a repeat. `complete` ends the body. A repeat is
    /// accepted even after the body was completed or the stream finished.
    pub fn write(&mut self, offset: u64, data: &[u8], complete: bool) -> Result<(), WriteError> {
        if !self.is_running() {
            let repeat = offset.saturating_add(data.len() as u64) <= self.written;
            return if repeat {
                Ok(())
            } else {
                Err(WriteError::Finished)
            };
        }
        if offset > self.written {
            return Err(WriteError::Gap {
                written: self.written,
            });
        }
        let new = &data[(self.written - offset).min(data.len() as u64) as usize..];
        if self.body_complete {
            return if new.is_empty() {
                Ok(())
            } else {
                Err(WriteError::Complete)
            };
        }
        if new.len() as u64 > self.outbox_free() {
            return Err(WriteError::Full {
                free: self.outbox_free(),
            });
        }
        if !new.is_empty() {
            append(&mut self.outbox, new);
            self.written += new.len() as u64;
        }
        self.body_complete = complete;
        Ok(())
    }

    /// Applies `update`, or explains why it is invalid: the head must not
    /// exceed [`MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES`], data must not start
    /// past what was received, must fit into the inbox and must follow the
    /// head, and the request body cannot have been sent beyond what was
    /// written.
    pub fn apply(&mut self, update: HttpStreamUpdate, time: Time) -> Result<(), String> {
        if update.sent > self.written {
            return Err(format!(
                "{} request body bytes reported as sent, but only {} were written",
                update.sent, self.written
            ));
        }
        if update.offset > self.received {
            return Err(format!(
                "data at offset {}, but only {} bytes were received",
                update.offset, self.received
            ));
        }
        let head = match (&self.head, update.head) {
            (None, Some(head)) => Some(head),
            (_, _) => None,
        };
        if let Some(head) = &head
            && head_bytes(head) > MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES
        {
            return Err(format!(
                "the response head takes {} bytes, more than {MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES}",
                head_bytes(head)
            ));
        }
        let skip = (self.received - update.offset).min(update.data.len() as u64) as usize;
        let data = &update.data[skip..];
        let new_bytes = head.as_ref().map_or(0, head_bytes) + data.len() as u64;
        if new_bytes > self.inbox_free() {
            return Err(format!(
                "{new_bytes} bytes do not fit into the {} free inbox bytes",
                self.inbox_free()
            ));
        }
        if self.head.is_none() && head.is_none() && (!data.is_empty() || update.end) {
            return Err("data before the response head".to_string());
        }
        if let Some(head) = head {
            self.head = Some(Arc::new(head));
            self.status = HttpStreamStatus::Open;
        }
        if !data.is_empty() {
            append(&mut self.inbox, data);
            self.received += data.len() as u64;
        }
        self.acknowledge_sent(update.sent);
        if update.end {
            self.finish(HttpStreamStatus::Ended, time);
        }
        Ok(())
    }

    /// Records that the request body was sent up to `sent` bytes, dropping
    /// those bytes from the outbox.
    fn acknowledge_sent(&mut self, sent: u64) {
        let mut drop = sent.saturating_sub(self.sent);
        while drop > 0 {
            let front = self.outbox.front_mut().expect("written bytes are buffered");
            if drop >= front.len() as u64 {
                drop -= front.len() as u64;
                self.outbox.pop_front();
            } else {
                *front = front.slice(drop as usize..);
                drop = 0;
            }
        }
        self.sent = self.sent.max(sent);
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
        use pb_metadata::http_stream_status::Status;
        let status = match &self.status {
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
            owner: Some(pb_types::CanisterId::from(self.owner)),
            owner_changes: self.owner_changes,
            tag: self.tag.clone(),
            node: Some(node_id_into_protobuf(self.node)),
            url: self.request.url.clone(),
            http_method: pb_metadata::HttpMethod::from(&self.request.method).into(),
            headers: self
                .request
                .headers
                .iter()
                .map(|header| pb_metadata::HttpHeader {
                    name: header.name.clone(),
                    value: header.value.clone(),
                })
                .collect(),
            opened_at_nanos: self.opened_at.as_nanos_since_unix_epoch(),
            status: Some(pb_metadata::HttpStreamStatus {
                status: Some(status),
            }),
            head: self.head.as_ref().map(|head| pb_metadata::HttpStreamHead {
                status: head.status.into(),
                headers: headers_to_proto(&head.headers),
            }),
            inbox: self.inbox.iter().map(|chunk| chunk.to_vec()).collect(),
            acknowledged: self.acknowledged,
            inbox_capacity: self.inbox_capacity,
            outbox: self.outbox.iter().map(|chunk| chunk.to_vec()).collect(),
            sent: self.sent,
            outbox_capacity: self.outbox_capacity,
            body_complete: self.body_complete,
            budget: Some(self.budget.into()),
            slot: self.slot.map(|slot| slot.get()),
            slot_timeouts: self.slot_timeouts,
            last_owner_call_nanos: self.last_owner_call.as_nanos_since_unix_epoch(),
            unfunded_since_nanos: self
                .unfunded_since
                .map(|time| time.as_nanos_since_unix_epoch()),
            fees_paid_until_nanos: self.fees_paid_until.as_nanos_since_unix_epoch(),
            finished_at_nanos: self
                .finished_at
                .map(|time| time.as_nanos_since_unix_epoch()),
        }
    }

    pub fn from_proto(
        stream: pb_metadata::HttpStream,
    ) -> Result<(HttpStreamId, HttpStream), ProxyDecodeError> {
        use pb_metadata::http_stream_status::Status;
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
        let head = stream
            .head
            .map(|head| {
                Ok::<_, ProxyDecodeError>(Arc::new(HttpStreamHead {
                    status: u16::try_from(head.status).map_err(|err| {
                        ProxyDecodeError::ValueOutOfRange {
                            typ: "HttpStreamHead::status",
                            err: err.to_string(),
                        }
                    })?,
                    headers: headers_from_proto(head.headers),
                }))
            })
            .transpose()?;
        let inbox: VecDeque<Bytes> = stream.inbox.into_iter().map(Bytes::from).collect();
        let outbox: VecDeque<Bytes> = stream.outbox.into_iter().map(Bytes::from).collect();
        let received =
            stream.acknowledged + inbox.iter().map(|chunk| chunk.len() as u64).sum::<u64>();
        let written = stream.sent + outbox.iter().map(|chunk| chunk.len() as u64).sum::<u64>();
        let budget: Cycles = try_from_option_field(stream.budget, "HttpStream::budget")?;
        Ok((
            HttpStreamId::from(stream.id),
            HttpStream {
                owner,
                owner_changes: stream.owner_changes,
                tag: stream.tag,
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
                head,
                inbox,
                acknowledged: stream.acknowledged,
                received,
                inbox_capacity: stream.inbox_capacity,
                outbox,
                sent: stream.sent,
                written,
                outbox_capacity: stream.outbox_capacity,
                body_complete: stream.body_complete,
                budget,
                slot: stream.slot.map(CallbackId::from),
                slot_timeouts: stream.slot_timeouts,
                last_owner_call: Time::from_nanos_since_unix_epoch(stream.last_owner_call_nanos),
                unfunded_since: stream
                    .unfunded_since_nanos
                    .map(Time::from_nanos_since_unix_epoch),
                fees_paid_until: Time::from_nanos_since_unix_epoch(stream.fees_paid_until_nanos),
                finished_at: stream
                    .finished_at_nanos
                    .map(Time::from_nanos_since_unix_epoch),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_test_utilities_types::ids::{canister_test_id, node_test_id};

    fn time(nanos: u64) -> Time {
        Time::from_nanos_since_unix_epoch(nanos)
    }

    fn stream() -> HttpStream {
        HttpStream::new(
            canister_test_id(1),
            5,
            Some(b"tag".to_vec()),
            node_test_id(2),
            Arc::new(HttpStreamRequest {
                url: "https://example.com".to_string(),
                method: CanisterHttpMethod::POST,
                headers: Arc::new(vec![CanisterHttpHeader {
                    name: "a".to_string(),
                    value: "b".to_string(),
                }]),
            }),
            time(7),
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

    /// The inbox bytes `head()` takes: its name and value, and 32 bytes.
    const HEAD_BYTES: u64 = 12 + 10 + 32;

    fn update(head: Option<HttpStreamHead>, offset: u64, data: &[u8]) -> HttpStreamUpdate {
        HttpStreamUpdate {
            head,
            offset,
            data: data.to_vec(),
            sent: 0,
            end: false,
        }
    }

    fn outbox(stream: &HttpStream) -> Vec<u8> {
        stream.outbox().flat_map(|chunk| chunk.to_vec()).collect()
    }

    #[test]
    fn updates_are_applied_once_and_in_order() {
        let mut stream = stream();
        assert_eq!(
            stream.apply(update(None, 0, b"abc"), time(8)),
            Err("data before the response head".to_string())
        );
        stream
            .apply(update(Some(head()), 0, b"abc"), time(8))
            .unwrap();
        assert_eq!(stream.status, HttpStreamStatus::Open);
        // A repeated update, here with more data, adds only what is new.
        stream
            .apply(update(Some(head()), 0, b"abcdefg"), time(9))
            .unwrap();
        assert_eq!(stream.received(), 7);
        assert_eq!(stream.inbox_bytes(), HEAD_BYTES + 7);
        assert!(stream.apply(update(None, 8, b"x"), time(9)).is_err());
    }

    #[test]
    fn reads_acknowledge_by_offset() {
        let mut stream = stream();
        stream
            .apply(update(Some(head()), 0, b"abc"), time(8))
            .unwrap();
        stream.apply(update(None, 3, b"defg"), time(8)).unwrap();
        assert_eq!(stream.read(0, 2), Ok((0, b"ab".to_vec())));
        // A repeated read returns the same data.
        assert_eq!(stream.read(0, 2), Ok((0, b"ab".to_vec())));
        assert_eq!(stream.read(2, 100), Ok((2, b"cdefg".to_vec())));
        assert_eq!(stream.inbox_bytes(), HEAD_BYTES + 5);
        assert_eq!(stream.read(7, 100), Ok((7, vec![])));
        assert!(stream.all_acknowledged());
        assert_eq!(stream.inbox_free(), 100 - HEAD_BYTES);
        assert_eq!(stream.read(8, 100), Err(7));
    }

    #[test]
    fn writes_name_their_offset() {
        let mut stream = stream();
        assert_eq!(
            stream.write(6, b"x", false),
            Err(WriteError::Gap { written: 5 })
        );
        // The end of the body so far, then a repeat that adds nothing.
        stream.write(5, b" world", false).unwrap();
        stream.write(5, b" world", false).unwrap();
        assert_eq!(stream.written(), 11);
        // A repeat that adds bytes appends only those.
        stream.write(8, b"rld!", true).unwrap();
        assert_eq!(stream.written(), 12);
        assert!(stream.body_complete);
        // A repeat of the completing write is accepted; new bytes are not.
        stream.write(8, b"rld!", true).unwrap();
        assert_eq!(stream.write(12, b"?", false), Err(WriteError::Complete));
        assert_eq!(outbox(&stream), b"hello world!");
        assert_eq!(stream.outbox().count(), 1);
        let sent = HttpStreamUpdate {
            sent: 7,
            ..Default::default()
        };
        stream.apply(sent, time(8)).unwrap();
        assert_eq!(outbox(&stream), b"orld!");
        assert_eq!(stream.outbox_free(), 50 - 5);
        let too_much = HttpStreamUpdate {
            sent: 13,
            ..Default::default()
        };
        assert!(stream.apply(too_much, time(8)).is_err());
    }

    #[test]
    fn finished_streams_accept_only_repeated_writes() {
        let mut stream = stream();
        stream.finish(HttpStreamStatus::Ended, time(8));
        stream.write(0, b"hello", false).unwrap();
        stream.write(3, b"lo", true).unwrap();
        assert_eq!(stream.write(3, b"lo!", false), Err(WriteError::Finished));
        assert_eq!(stream.write(9, b"x", false), Err(WriteError::Finished));
        assert_eq!(stream.written(), 5);
        assert!(!stream.body_complete);
    }

    #[test]
    fn heads_over_the_limit_are_rejected() {
        let mut stream = HttpStream::new(
            canister_test_id(1),
            0,
            None,
            node_test_id(2),
            stream().request,
            time(7),
            1 << 20,
            0,
            vec![],
            true,
            Cycles::new(0),
        );
        // 1,537 empty headers take 32 bytes each, more than 48 KiB together.
        let head = |headers| HttpStreamHead {
            status: 200,
            headers: vec![
                HttpHeader {
                    name: String::new(),
                    value: String::new(),
                };
                headers
            ],
        };
        let err = stream
            .apply(update(Some(head(1_537)), 0, b""), time(8))
            .unwrap_err();
        assert!(err.contains("response head"), "{err}");
        assert_eq!(stream.head(), None);
        stream
            .apply(update(Some(head(1_536)), 0, b""), time(8))
            .unwrap();
        assert_eq!(stream.inbox_bytes(), 48 * 1024);
    }

    #[test]
    fn chunks_hold_at_most_64_kib() {
        let mut stream = HttpStream::new(
            canister_test_id(1),
            0,
            None,
            node_test_id(2),
            stream().request,
            time(7),
            1 << 20,
            1 << 20,
            vec![4; 200_000],
            false,
            Cycles::new(0),
        );
        let chunk_sizes = |chunks: &mut dyn Iterator<Item = &Bytes>| {
            chunks.map(|chunk| chunk.len()).collect::<Vec<_>>()
        };
        assert_eq!(
            chunk_sizes(&mut stream.outbox()),
            vec![65_536, 65_536, 65_536, 3_392]
        );
        stream.apply(update(Some(head()), 0, b""), time(8)).unwrap();
        stream
            .apply(update(None, 0, &[1; 100_000]), time(8))
            .unwrap();
        assert_eq!(chunk_sizes(&mut stream.inbox.iter()), vec![65_536, 34_464]);
        // A partly acknowledged chunk keeps at most its own 64 KiB alive.
        stream.read(99_999, 0).unwrap();
        assert_eq!(chunk_sizes(&mut stream.inbox.iter()), vec![1]);
        assert_eq!(stream.inbox_bytes(), HEAD_BYTES + 1);
    }

    #[test]
    fn small_chunks_are_merged() {
        let mut stream = HttpStream::new(
            canister_test_id(1),
            0,
            None,
            node_test_id(2),
            stream().request,
            time(7),
            1 << 20,
            1 << 20,
            vec![],
            false,
            Cycles::new(0),
        );
        stream.apply(update(Some(head()), 0, b""), time(8)).unwrap();
        // 1,000 updates of 100 bytes take two chunks, the first one full.
        for i in 0..1_000 {
            stream
                .apply(update(None, i * 100, &[1; 100]), time(8))
                .unwrap();
        }
        // A large update fills up the last chunk first.
        stream
            .apply(update(None, 100_000, &[2; 70_000]), time(8))
            .unwrap();
        assert_eq!(stream.to_proto(HttpStreamId::from(1)).inbox.len(), 3);
        let (offset, data) = stream.read(0, u64::MAX).unwrap();
        assert_eq!(offset, 0);
        assert_eq!(data, [vec![1; 100_000], vec![2; 70_000]].concat());

        for i in 0..1_000 {
            stream.write(i * 10, &[3; 10], false).unwrap();
        }
        assert_eq!(stream.outbox().count(), 1);
        assert_eq!(outbox(&stream), vec![3; 10_000]);
    }

    #[test]
    fn streams_reserve_their_capacity_while_they_run() {
        let mut stream = stream();
        // Inbox and outbox capacity, while the request body can grow.
        assert_eq!(stream.reserved_bytes(), 100 + 50);
        stream
            .apply(update(Some(head()), 0, b"abc"), time(8))
            .unwrap();
        assert_eq!(stream.reserved_bytes(), 100 + 50);

        // Once the body is complete, only the request bytes it still holds.
        stream.write(5, b"!", true).unwrap();
        assert_eq!(stream.reserved_bytes(), 100 + 6);
        let sent = HttpStreamUpdate {
            offset: 3,
            sent: 4,
            ..Default::default()
        };
        stream.apply(sent, time(8)).unwrap();
        assert_eq!(stream.reserved_bytes(), 100 + 2);

        // Once finished, only the bytes it holds: the head, the unacknowledged
        // data and the unsent request bytes.
        stream.finish(HttpStreamStatus::Ended, time(9));
        assert_eq!(stream.reserved_bytes(), HEAD_BYTES + 3 + 2);
        stream.read(3, 0).unwrap();
        assert_eq!(stream.reserved_bytes(), HEAD_BYTES + 2);

        stream.drop_buffers();
        assert_eq!(stream.reserved_bytes(), 0);
        assert_eq!(stream.head(), None);
        assert!(stream.all_acknowledged());
        assert_eq!(stream.outbox().count(), 0);
        // Repeats of written bytes are still recognized.
        stream.write(0, b"hello!", true).unwrap();
    }

    #[test]
    fn writes_must_fit() {
        let mut stream = stream();
        assert_eq!(
            stream.write(5, &[0; 46], false),
            Err(WriteError::Full { free: 45 })
        );
    }

    #[test]
    fn proto_round_trip() {
        let mut stream = stream();
        stream
            .apply(update(Some(head()), 0, b"abc"), time(8))
            .unwrap();
        stream.read(1, 0).unwrap();
        stream.write(5, b"!", true).unwrap();
        stream.finish(
            HttpStreamStatus::Failed(HttpStreamFailure {
                code: 2,
                message: "reset".to_string(),
            }),
            time(10),
        );
        stream.slot = Some(CallbackId::from(9));
        stream.slot_timeouts = 2;
        stream.unfunded_since = Some(time(11));
        stream.fees_paid_until = time(12);
        let id = HttpStreamId::from(3);

        let (decoded_id, decoded) = HttpStream::from_proto(stream.to_proto(id)).unwrap();
        assert_eq!(decoded_id, id);
        assert_eq!(decoded, stream);
    }
}
