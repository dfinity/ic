use ic_error_types::RejectCode;
use ic_types::messages::{MAX_INTER_CANISTER_PAYLOAD_IN_BYTES, Payload, RejectContext, Response};

pub(crate) mod demux;
pub(crate) mod stream_builder;
pub(crate) mod stream_handler;

/// Replaces the payload of `response`, which is too large to be routed to another subnet,
/// with a reject.
pub(crate) fn reject_response_too_large_for_remote(response: &mut Response) {
    response.response_payload = Payload::Reject(RejectContext::new(
        RejectCode::SysTransient,
        format!(
            "Response of {} bytes exceeds the limit of {} bytes for a caller on another subnet",
            response.payload_size_bytes(),
            MAX_INTER_CANISTER_PAYLOAD_IN_BYTES
        ),
    ));
}
