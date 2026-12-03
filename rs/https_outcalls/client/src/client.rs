use crate::metrics::Metrics;
use candid::{Decode, Encode};
use ic_error_types::{RejectCode, UserError};
use ic_https_outcalls_pricing::{
    AdapterLimits, BudgetTracker, MAX_RESPONSE_TIME, NetworkUsage, PricingError, PricingFactory,
};
use ic_https_outcalls_service::{
    CanisterHttpErrorKind, HttpHeader, HttpMethod, HttpsOutcallRequest, HttpsOutcallResponse,
    HttpsOutcallResult, https_outcall_result,
    https_outcalls_service_client::HttpsOutcallsServiceClient,
};
use ic_interfaces::execution_environment::{
    TransformExecutionInput, TransformExecutionService, TransformStart,
};
use ic_interfaces_adapter_client::{NonBlockingChannel, SendError, TryReceiveError};
use ic_logger::{ReplicaLogger, info, warn};
use ic_management_canister_types_private::{
    BoundedHttpHeaders, CanisterHttpResponsePayload, TransformArgs, decoder_config,
};
use ic_metrics::MetricsRegistry;
use ic_types::{
    CanisterId, CountBytes, NumBytes, NumInstructions,
    canister_http::{
        CanisterHttpHeader, CanisterHttpMethod, CanisterHttpPaymentReceipt, CanisterHttpReject,
        CanisterHttpRequest, CanisterHttpRequestContext, CanisterHttpResponse,
        CanisterHttpResponseContent, MAX_CANISTER_HTTP_RESPONSE_BYTES,
        MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES, Replication, Transform,
        validate_http_headers_and_body,
    },
    ingress::WasmResult,
    messages::{Query, QuerySource},
};
use ic_utils::str::StrEllipsize;
use std::{
    sync::{Arc, atomic::AtomicU64},
    time::{Duration, Instant},
};
use tokio::{
    runtime::Handle,
    sync::mpsc::{
        Receiver, Sender, channel,
        error::{TryRecvError, TrySendError},
    },
    time::{timeout, timeout_at},
};
use tonic::{Code, transport::Channel};
use tower::util::Oneshot;
use tracing::instrument;

/// How much longer than the timeout it passes to the adapter the client waits for
/// the adapter's response.
const ADAPTER_RESPONSE_GRACE: Duration = Duration::from_secs(1);

/// This client is returned if we fail to make connection to canister http adapter.
pub struct BrokenCanisterHttpClient {}

impl NonBlockingChannel<CanisterHttpRequest> for BrokenCanisterHttpClient {
    type Response = (CanisterHttpResponse, CanisterHttpPaymentReceipt);
    fn send(
        &self,
        _canister_http_request: CanisterHttpRequest,
    ) -> Result<(), SendError<CanisterHttpRequest>> {
        Err(SendError::BrokenConnection)
    }

    fn try_receive(&mut self) -> Result<Self::Response, TryReceiveError> {
        Err(TryReceiveError::Empty)
    }
}

/// The interface provides two non-blocking function - "send" and "try_receive".
pub struct CanisterHttpAdapterClientImpl {
    rt_handle: Handle,
    grpc_channel: Channel,
    tx: Sender<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
    rx: Receiver<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
    query_service: TransformExecutionService,
    metrics: Metrics,
    pricing_factory: PricingFactory,
    log: ReplicaLogger,
    /// The response time to charge for instead of the time an outcall actually
    /// took, if any. See [`Self::without_response_time_charge`].
    charged_response_time: Option<Duration>,
}

impl CanisterHttpAdapterClientImpl {
    pub fn new(
        rt_handle: Handle,
        grpc_channel: Channel,
        query_service: TransformExecutionService,
        inflight_requests: usize,
        metrics_registry: MetricsRegistry,
        log: ReplicaLogger,
    ) -> Self {
        let (tx, rx) = channel(inflight_requests);
        let metrics = Metrics::new(&metrics_registry);
        let pricing_factory = PricingFactory::new(&metrics_registry, log.clone());
        Self {
            rt_handle,
            grpc_channel,
            tx,
            rx,
            query_service,
            metrics,
            pricing_factory,
            log,
            charged_response_time: None,
        }
    }

    /// Charges every outcall as if its response had arrived instantaneously,
    /// instead of charging for the time it actually took.
    ///
    /// The time an outcall took is wall-clock time, so what it is charged for
    /// depends on how fast and how loaded the machine running it is. A test
    /// framework that answers outcalls itself has no meaningful response time to
    /// charge for, and wants the cost of an outcall to be reproducible, so it
    /// charges for none.
    pub fn without_response_time_charge(mut self) -> Self {
        self.charged_response_time = Some(Duration::ZERO);
        self
    }
}

impl NonBlockingChannel<CanisterHttpRequest> for CanisterHttpAdapterClientImpl {
    type Response = (CanisterHttpResponse, CanisterHttpPaymentReceipt);
    /// Enqueues a request that will be send to the canister http adapter iff we don't have
    /// more than 'inflight_requests' requests waiting to be consumed by the
    /// client.
    #[instrument(skip_all)]
    fn send(
        &self,
        canister_http_request: CanisterHttpRequest,
    ) -> Result<(), SendError<CanisterHttpRequest>> {
        // Accept the request iff we can secure capacity for sending the response back.
        let permit = match self.tx.clone().try_reserve_owned() {
            Ok(permit) => permit,
            Err(err) => {
                return match err {
                    TrySendError::Full(_) => Err(SendError::Full(canister_http_request)),
                    // In the code we never close the channel and we always have at receiver as data member of self.
                    TrySendError::Closed(_) => {
                        panic!("Consensus<->Canister Http client channel should never be closed")
                    }
                };
            }
        };

        // Tonic clients use &mut self and can only send one request at a time.
        // It is suggested to clone the underlying channel which is cheap.
        // https://docs.rs/tonic/latest/tonic/transport/struct.Channel.html
        let mut http_adapter_client = HttpsOutcallsServiceClient::new(self.grpc_channel.clone());
        let query_handler = self.query_service.clone();
        let metrics = self.metrics.clone();
        let pricing_factory = self.pricing_factory.clone();
        let log = self.log.clone();
        let charged_response_time = self.charged_response_time;

        // Spawn an async task that sends the canister http request to the adapter and awaits the response.
        // After receiving the response from the adapter an optional transform is applied by doing an upcall to execution.
        // Once final response is available send the response over to the channel making it available to the client.
        self.rt_handle.spawn(async move {
            let CanisterHttpRequest {
                id: request_id,
                context: request_context,
                socks_proxy_addrs,
                dispatch_time,
            } = canister_http_request;

            let mut budget = pricing_factory.new_tracker(&request_context);
            let request_size = request_context.variable_parts_size();

            let request_sender = request_context.request.sender;
            let reply_callback_id = request_context.request.sender_reply_callback;
            let time_left = request_context
                .effective_deadline()
                .saturating_duration_since(dispatch_time);
            let deadline = tokio::time::Instant::now() + time_left;
            let CanisterHttpRequestContext {
                url: request_url,
                headers: request_headers,
                body: request_body,
                http_method: request_http_method,
                transform: request_transform,
                replication: request_replication,
                max_response_bytes: request_max_response_bytes,
                ..
            } = request_context;

            // The response size cap the caller asked for, which is what we hold
            // the final (post-transform) response to.
            let max_response_size_bytes = request_max_response_bytes
                .map_or(MAX_CANISTER_HTTP_RESPONSE_BYTES, |bytes| bytes.get());
            let is_flexible = matches!(request_replication, Replication::Flexible { .. });

            let mut payload = async {
                // Execute the HTTP request and get the adapter response.
                let (adapter_response, downloaded_bytes, elapsed) = execute_http_request(
                    &mut http_adapter_client,
                    request_url,
                    request_http_method,
                    &request_headers,
                    request_body.as_deref().map(Vec::as_slice),
                    socks_proxy_addrs,
                    &mut *budget,
                    time_left,
                    charged_response_time,
                )
                .await?;

                // Validate and convert the adapter response.
                let canister_http_payload = validate_response(adapter_response)?;

                metrics
                    .http_request_duration
                    .with_label_values(&[
                        canister_http_payload.status.to_string().as_str(),
                        request_http_method.as_str(),
                    ])
                    .observe(elapsed.as_secs_f64());

                // Only apply the transform if a function name is specified
                let transform_timer = metrics.transform_execution_duration.start_timer();
                let transformed_payload = match &request_transform {
                    Some(transform) => {
                        let (transform_result, instruction_count) = transform_adapter_response(
                            &mut *budget,
                            query_handler,
                            canister_http_payload,
                            request_sender,
                            transform,
                            deadline,
                        )
                        .await;
                        metrics
                            .transform_instructions
                            .observe(instruction_count as f64);
                        let transform_result_size = match &transform_result {
                            Ok(data) => data.len(),
                            Err(reject) => reject.message.len(),
                        };

                        info!(
                            log,
                            "Received canister http response: request_size: {}, \
                            response_time {}, downloaded_bytes {}, reply_callback_id {}, \
                            sender {}, process_id: {}, transformed_response_size: {}, \
                            transform_instructions_used: {}, max_response_size: {}",
                            request_size,
                            elapsed.as_millis(),
                            downloaded_bytes,
                            reply_callback_id,
                            request_sender,
                            std::process::id(),
                            transform_result_size,
                            instruction_count,
                            max_response_size_bytes,
                        );

                        if transform_result_size as u64 > max_response_size_bytes {
                            return Err(CanisterHttpReject {
                                reject_code: RejectCode::SysFatal,
                                message: format!(
                                    "Transformed http response exceeds limit: {max_response_size_bytes}"
                                ),
                            });
                        }

                        // A flexible outcall's responses have to be valid `http_request_result`s.
                        if is_flexible
                            && let Ok(data) = &transform_result
                            && let Err(err) = Decode!([decoder_config()]; data, CanisterHttpResponsePayload)
                        {
                            return Err(CanisterHttpReject {
                                reject_code: RejectCode::SysFatal,
                                message: format!(
                                    "Transformed http response is not a valid http_request_result: {err}"
                                ),
                            });
                        }

                        transform_result
                    }
                    None => Encode!(&canister_http_payload).map_err(|encode_error| {
                        CanisterHttpReject {
                            reject_code: RejectCode::SysFatal,
                            message: format!(
                                "Failed to parse adapter http response \
                                    to 'http_response' candid: {encode_error}"
                            ),
                        }
                    }),
                };
                transform_timer.observe_duration();
                transformed_payload
            }
            .await;

            // Truncate an oversized reject message before pricing and gossiping
            // it, so the gossip cost reflects what is actually gossiped.
            if let Err(reject) = &mut payload
                && reject.message.len() > MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES
            {
                warn!(
                    log,
                    "Pruning oversized reject message for request {}: \
                     original size {}, new size {}",
                    request_id,
                    reject.message.len(),
                    MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES,
                );
                reject.message = reject
                    .message
                    .ellipsize(MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES, 90);
            }

            // Account for the cost of gossiping the final (post-transform)
            // response to peers before creating the receipt.
            let response_size = match &payload {
                Ok(response) => response.len(),
                Err(reject) => reject.count_bytes(),
            };
            let payload = budget
                .subtract_gossip_usage(NumBytes::from(response_size as u64))
                .map_err(|PricingError::InsufficientCycles| CanisterHttpReject {
                    reject_code: RejectCode::CanisterReject,
                    message: "Insufficient cycles".to_string(),
                })
                .and(payload);

            // Create the payment receipt after all processing is complete.
            let receipt = budget.create_payment_receipt();

            let replication = request_replication.kind();
            permit.send((
                CanisterHttpResponse {
                    id: request_id,
                    content: match payload {
                        Ok(resp) => {
                            metrics
                                .request_total
                                .with_label_values(&[
                                    "success",
                                    request_http_method.as_str(),
                                    replication.as_str(),
                                ])
                                .inc();
                            CanisterHttpResponseContent::Success(resp)
                        }
                        Err(reject) => {
                            metrics
                                .request_total
                                .with_label_values(&[
                                    reject.reject_code.as_str(),
                                    request_http_method.as_str(),
                                    replication.as_str(),
                                ])
                                .inc();
                            CanisterHttpResponseContent::Reject(reject)
                        }
                    },
                },
                receipt,
            ));
        });
        Ok(())
    }

    /// Returns an available canister http response.
    #[instrument(skip_all)]
    fn try_receive(&mut self) -> Result<Self::Response, TryReceiveError> {
        self.rx.try_recv().map_err(|e| match e {
            TryRecvError::Empty => TryReceiveError::Empty,
            TryRecvError::Disconnected => {
                // In the code we never close the channel and we always have at least one sender stored as data member of self.
                panic!("Consensus<->Canister Http client channel should never be closed")
            }
        })
    }
}

/// Sends the HTTPS outcall via the adapter and accounts for the network
/// resources consumed against `budget`. Returns the raw adapter response,
/// the number of bytes downloaded as reported by the adapter, and the
/// elapsed wall-clock duration as measured by the client.
async fn execute_http_request(
    adapter_client: &mut HttpsOutcallsServiceClient<Channel>,
    url: String,
    http_method: CanisterHttpMethod,
    headers: &[CanisterHttpHeader],
    body: Option<&[u8]>,
    socks_proxy_addrs: Vec<String>,
    budget: &mut dyn BudgetTracker,
    time_left: Duration,
    charged_response_time: Option<Duration>,
) -> Result<(HttpsOutcallResponse, NumBytes, Duration), CanisterHttpReject> {
    // The request has already timed out, so don't start it.
    if time_left.is_zero() {
        return Err(deadline_exceeded());
    }
    let AdapterLimits {
        max_response_size,
        max_response_time,
    } = budget.get_adapter_limits();
    let response_time_limit = time_left.min(max_response_time);
    // The adapter reads a timeout of 0 ms as none, so a limit below 1 ms ends the request here.
    let timeout_ms = u64::try_from(response_time_limit.as_millis()).unwrap_or(u64::MAX);
    if timeout_ms == 0 {
        return Err(deadline_reject(response_time_limit, max_response_time));
    }

    let proto_req = HttpsOutcallRequest {
        url,
        method: match http_method {
            CanisterHttpMethod::GET => HttpMethod::Get.into(),
            CanisterHttpMethod::POST => HttpMethod::Post.into(),
            CanisterHttpMethod::HEAD => HttpMethod::Head.into(),
            CanisterHttpMethod::PUT => HttpMethod::Put.into(),
            CanisterHttpMethod::DELETE => HttpMethod::Delete.into(),
            CanisterHttpMethod::PATCH => HttpMethod::Patch.into(),
        },
        max_response_size_bytes: max_response_size.get(),
        headers: headers
            .iter()
            .map(|h| HttpHeader {
                name: h.name.clone(),
                value: h.value.clone(),
            })
            .collect(),
        body: body.unwrap_or_default().to_vec(),
        socks_proxy_addrs,
        timeout_ms,
    };

    // The adapter ends the request at `response_time_limit` and still reports what it
    // downloaded; the grace only matters if the adapter does not respond.
    let (grpc_result, elapsed) = timeout_with_capped_metric(
        response_time_limit,
        ADAPTER_RESPONSE_GRACE,
        adapter_client.https_outcall(proto_req),
    )
    .await;

    let adapter_result = match grpc_result {
        Ok(Ok(adapter_response)) => Ok(adapter_response.into_inner()),
        Ok(Err(grpc_status)) => Err(CanisterHttpReject {
            reject_code: grpc_status_code_to_reject(grpc_status.code()),
            message: grpc_status.message().to_string(),
        }),
        Err(_deadline) => Err(deadline_reject(response_time_limit, max_response_time)),
    };

    // Every attempt occupied the adapter for `elapsed`, whether or not it got as
    // far as a response, so all of them are charged for that time (and for what
    // they did download) before any error is returned.
    let downloaded_bytes = NumBytes::from(match &adapter_result {
        Ok(HttpsOutcallResult { metrics, .. }) => metrics.map_or(0, |m| m.downloaded_bytes),
        Err(_) => 0,
    });
    budget
        .subtract_network_usage(NetworkUsage {
            response_size: downloaded_bytes,
            // The measured time is still what the metrics and the log report; only
            // what the request is charged for can be overridden.
            response_time: charged_response_time.unwrap_or(elapsed),
        })
        .map_err(|PricingError::InsufficientCycles| CanisterHttpReject {
            reject_code: RejectCode::CanisterReject,
            message: "Insufficient cycles".to_string(),
        })?;

    let HttpsOutcallResult { result, .. } = adapter_result?;

    let response = match result {
        Some(https_outcall_result::Result::Response(https_outcall_response)) => {
            Ok(https_outcall_response)
        }
        Some(https_outcall_result::Result::Error(canister_http_error)) => {
            let reject_code = match canister_http_error.kind() {
                CanisterHttpErrorKind::InvalidInput => RejectCode::SysFatal,
                CanisterHttpErrorKind::Connection => RejectCode::SysTransient,
                CanisterHttpErrorKind::LimitExceeded => RejectCode::SysFatal,
                CanisterHttpErrorKind::Internal => RejectCode::SysTransient,
                CanisterHttpErrorKind::Timeout => RejectCode::SysFatal,
                CanisterHttpErrorKind::DeadlineExceeded => {
                    return Err(deadline_reject(response_time_limit, max_response_time));
                }
                CanisterHttpErrorKind::Unspecified => RejectCode::SysFatal,
            };
            Err(CanisterHttpReject {
                reject_code,
                message: canister_http_error.message,
            })
        }
        None => Err(CanisterHttpReject {
            reject_code: RejectCode::SysFatal,
            message: "Adapter returned empty result".to_string(),
        }),
    }?;
    Ok((response, downloaded_bytes, elapsed))
}

/// Convert the raw adapter response into a [`CanisterHttpResponsePayload`]
/// and validate its headers and body.
fn validate_response(
    response: HttpsOutcallResponse,
) -> Result<CanisterHttpResponsePayload, CanisterHttpReject> {
    let HttpsOutcallResponse {
        status,
        headers,
        content: body,
    } = response;
    let canister_http_payload = CanisterHttpResponsePayload {
        status: status as u128,
        headers: BoundedHttpHeaders::new(
            headers
                .into_iter()
                .map(|HttpHeader { name, value }| {
                    ic_management_canister_types_private::HttpHeader { name, value }
                })
                .collect(),
        ),
        body,
    };
    validate_http_headers_and_body(
        canister_http_payload.headers.get(),
        &canister_http_payload.body,
    )
    .map_err(|e| CanisterHttpReject {
        reject_code: RejectCode::SysFatal,
        message: UserError::from(e).description().to_string(),
    })?;
    Ok(canister_http_payload)
}

/// Make upcall to execution to transform the response, giving up at `deadline`
/// unless the transform has started by then.
/// This gives the ability to prune volatile fields before passing the response to consensus.
async fn transform_adapter_response(
    budget: &mut dyn BudgetTracker,
    query_handler: TransformExecutionService,
    canister_http_response: CanisterHttpResponsePayload,
    transform_canister: CanisterId,
    transform: &Transform,
    deadline: tokio::time::Instant,
) -> (Result<Vec<u8>, CanisterHttpReject>, u64) {
    let transform_limit = budget.get_transform_limit();

    let transform_args = TransformArgs {
        response: canister_http_response,
        context: transform.context.clone(),
    };

    let instruction_observation = Arc::new(AtomicU64::new(0));

    let instruction_observation_clone = instruction_observation.clone();

    let execution_result = async move {
        let method_payload =
            Encode!(&transform_args).map_err(|encode_error| CanisterHttpReject {
                reject_code: RejectCode::SysFatal,
                message: format!(
                    "Failed to parse http response to 'http_response' candid: {encode_error}"
                ),
            })?;

        let query = Query {
            source: QuerySource::System,
            receiver: transform_canister,
            method_name: transform.method_name.to_string(),
            method_payload,
        };

        let start = TransformStart::default();
        let query_execution_input = TransformExecutionInput {
            query,
            instruction_observation: instruction_observation_clone,
            max_instructions: transform_limit,
            start: start.clone(),
        };

        let mut call = std::pin::pin!(Oneshot::new(query_handler, query_execution_input));
        let call_result = match timeout_at(deadline, call.as_mut()).await {
            Ok(call_result) => call_result,
            // It hasn't started, and now the query handler won't start it.
            Err(_) if start.claim() => return Err(deadline_exceeded()),
            // It has started, so wait for it to finish and charge for it.
            Err(_) => call.await,
        };

        match call_result {
            Ok(query_response) => match query_response {
                Ok((res, _time)) => match res {
                    Ok(wasm_result) => match wasm_result {
                        WasmResult::Reply(reply) => Ok(reply),
                        WasmResult::Reject(reject_message) => Err(CanisterHttpReject {
                            reject_code: RejectCode::CanisterReject,
                            message: reject_message,
                        }),
                    },
                    Err(user_error) => Err(CanisterHttpReject {
                        reject_code: user_error.reject_code(),
                        message: user_error.to_string(),
                    }),
                },
                Err(query_execution_error) => Err(CanisterHttpReject {
                    reject_code: RejectCode::SysTransient,
                    message: query_execution_error.to_string(),
                }),
            },
            Err(err) => Err(CanisterHttpReject {
                reject_code: RejectCode::SysFatal,
                message: format!(
                    "Calling transform function '{}' failed: {}",
                    transform.method_name, err
                ),
            }),
        }
    }
    .await;

    let instructions_used = instruction_observation.load(std::sync::atomic::Ordering::Relaxed);

    if let Err(PricingError::InsufficientCycles) =
        budget.subtract_transform_usage(NumInstructions::from(instructions_used))
    {
        debug_assert!(
            execution_result.is_err(),
            "Transform should fail if insufficient cycles"
        );
        (
            Err(CanisterHttpReject {
                reject_code: RejectCode::CanisterReject,
                message: "Insufficient cycles".to_string(),
            }),
            instructions_used,
        )
    } else {
        (execution_result, instructions_used)
    }
}

fn deadline_exceeded() -> CanisterHttpReject {
    CanisterHttpReject {
        reject_code: RejectCode::SysTransient,
        message: "Deadline Exceeded".to_string(),
    }
}

/// The reject for a request that ran out of its `response_time_limit`.
fn deadline_reject(
    response_time_limit: Duration,
    max_response_time: Duration,
) -> CanisterHttpReject {
    // A deadline below the protocol maximum that the request's timeout didn't set
    // is one the request's allowance imposed, so exceeding it means the request ran
    // out of cycles to pay for more time rather than that the server was slow.
    if response_time_limit == max_response_time && max_response_time < MAX_RESPONSE_TIME {
        CanisterHttpReject {
            reject_code: RejectCode::CanisterReject,
            message: "Insufficient cycles".to_string(),
        }
    } else {
        deadline_exceeded()
    }
}

pub fn grpc_status_code_to_reject(code: Code) -> RejectCode {
    match code {
        // TODO: Is unavailable really transient
        Code::Unavailable => RejectCode::SysTransient,
        Code::InvalidArgument => RejectCode::SysFatal,
        _ => RejectCode::SysFatal,
    }
}

/// Wraps a future in a timeout of `limit` plus `grace` and caps the elapsed time to
/// `limit`. The returned duration is always less than or equal to `limit`.
async fn timeout_with_capped_metric<F>(
    limit: Duration,
    grace: Duration,
    future: F,
) -> (Result<F::Output, tokio::time::error::Elapsed>, Duration)
where
    F: std::future::Future,
{
    let start = Instant::now();
    let result = timeout(limit + grace, future).await;
    (result, std::cmp::min(start.elapsed(), limit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_https_outcalls_pricing::CanisterCyclesCostSchedule;
    use ic_https_outcalls_service::{
        CanisterHttpAdapterMetrics, CanisterHttpError, HttpsOutcallRequest, HttpsOutcallResponse,
        HttpsOutcallResult,
        https_outcalls_service_server::{HttpsOutcallsService, HttpsOutcallsServiceServer},
    };
    use ic_interfaces::execution_environment::{QueryExecutionError, QueryExecutionResponse};
    use ic_logger::replica_logger::no_op_logger;
    use ic_test_utilities_metrics::{HistogramStats, fetch_histogram_stats};
    use ic_test_utilities_types::messages::RequestBuilder;
    use ic_types::{
        NumberOfNodes, RegistryVersion,
        canister_http::{
            CANDID_OVERHEAD_RESERVE_BYTES, CANISTER_HTTP_TIMEOUT_INTERVAL,
            MAX_CANISTER_HTTP_RESPONSE_BYTES, PricingVersion, RefundStatus, Replication, Transform,
        },
    };
    use ic_types::{
        canister_http::CanisterHttpMethod, messages::CallbackId, time::CoarseTime,
        time::UNIX_EPOCH, time::current_time,
    };
    use std::convert::TryFrom;
    use std::time::Duration;
    use tonic::{
        Request, Response, Status,
        transport::{Channel, Endpoint, Server, Uri},
    };
    use tower::{Service, ServiceExt, service_fn, util::BoxCloneService};
    use tower_test::mock::Handle;

    #[derive(Clone)]
    pub struct SingleResponseAdapter {
        /// `None` never responds at all, so that only the client's deadline can
        /// end the call.
        response: Option<Result<HttpsOutcallResult, (Code, String)>>,
    }

    impl SingleResponseAdapter {
        fn new(response: Result<HttpsOutcallResult, (Code, String)>) -> Self {
            Self {
                response: Some(response),
            }
        }

        fn hanging() -> Self {
            Self { response: None }
        }
    }

    #[tonic::async_trait]
    impl HttpsOutcallsService for SingleResponseAdapter {
        async fn https_outcall(
            &self,
            _request: Request<HttpsOutcallRequest>,
        ) -> Result<Response<HttpsOutcallResult>, Status> {
            match self.response.clone() {
                Some(Ok(resp)) => Ok(Response::new(resp)),
                Some(Err((code, msg))) => Err(Status::new(code, msg)),
                None => std::future::pending().await,
            }
        }
    }

    /// Ends every request at the timeout it carries, the way the adapter does,
    /// reporting `downloaded_bytes`.
    struct DeadlineAdapter {
        downloaded_bytes: u64,
    }

    #[tonic::async_trait]
    impl HttpsOutcallsService for DeadlineAdapter {
        async fn https_outcall(
            &self,
            request: Request<HttpsOutcallRequest>,
        ) -> Result<Response<HttpsOutcallResult>, Status> {
            tokio::time::sleep(Duration::from_millis(request.get_ref().timeout_ms)).await;
            Ok(Response::new(HttpsOutcallResult {
                metrics: Some(CanisterHttpAdapterMetrics {
                    downloaded_bytes: self.downloaded_bytes,
                }),
                result: Some(https_outcall_result::Result::Error(CanisterHttpError {
                    kind: CanisterHttpErrorKind::DeadlineExceeded as i32,
                    message: "Deadline Exceeded".to_string(),
                })),
            }))
        }
    }

    async fn setup_adapter_mock(
        adapter_response: Result<HttpsOutcallResult, (Code, String)>,
    ) -> Channel {
        serve_mock_adapter(SingleResponseAdapter::new(adapter_response)).await
    }

    async fn setup_hanging_adapter_mock() -> Channel {
        serve_mock_adapter(SingleResponseAdapter::hanging()).await
    }

    /// Serves `mock_adapter` over a fresh in-memory gRPC connection and returns the
    /// client end of it.
    async fn serve_mock_adapter(mock_adapter: impl HttpsOutcallsService) -> Channel {
        let (client, server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            Server::builder()
                .add_service(HttpsOutcallsServiceServer::new(mock_adapter))
                .serve_with_incoming(futures::stream::iter(vec![Ok::<_, std::io::Error>(server)]))
                .await
        });

        let mut client = Some(client);
        Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let client = client.take();

                async move {
                    if let Some(client) = client {
                        Ok(hyper_util::rt::TokioIo::new(client))
                    } else {
                        Err(std::io::Error::other("Client already taken"))
                    }
                }
            }))
            .await
            .unwrap()
    }

    /// A [`BudgetTracker`] that grants a fixed deadline and records the network
    /// usage it is charged, so that the accounting of an outcall attempt can be
    /// observed without going through a real pricing version.
    struct RecordingTracker {
        max_response_time: Duration,
        network_usage: Vec<(NumBytes, Duration)>,
    }

    impl RecordingTracker {
        fn with_deadline(max_response_time: Duration) -> Self {
            Self {
                max_response_time,
                network_usage: Vec::new(),
            }
        }
    }

    impl BudgetTracker for RecordingTracker {
        fn get_adapter_limits(&self) -> AdapterLimits {
            AdapterLimits {
                max_response_size: NumBytes::from(MAX_CANISTER_HTTP_RESPONSE_BYTES),
                max_response_time: self.max_response_time,
            }
        }
        fn subtract_network_usage(
            &mut self,
            network_usage: NetworkUsage,
        ) -> Result<(), PricingError> {
            self.network_usage
                .push((network_usage.response_size, network_usage.response_time));
            Ok(())
        }
        fn get_transform_limit(&self) -> NumInstructions {
            NumInstructions::from(0)
        }
        fn subtract_transform_usage(&mut self, _: NumInstructions) -> Result<(), PricingError> {
            Ok(())
        }
        fn subtract_gossip_usage(&mut self, _: NumBytes) -> Result<(), PricingError> {
            Ok(())
        }
        fn create_payment_receipt(&self) -> CanisterHttpPaymentReceipt {
            CanisterHttpPaymentReceipt::default()
        }
    }

    async fn execute_mock_http_request(
        grpc_channel: Channel,
        budget: &mut dyn BudgetTracker,
        time_left: Duration,
    ) -> Result<(HttpsOutcallResponse, NumBytes, Duration), CanisterHttpReject> {
        execute_http_request(
            &mut HttpsOutcallsServiceClient::new(grpc_channel),
            "http://notused.invalid".to_string(),
            CanisterHttpMethod::GET,
            &[],
            None,
            Vec::new(),
            budget,
            time_left,
            None,
        )
        .await
    }

    /// An attempt that the adapter fails outright still occupied it for as long as
    /// it took to fail, so that time is accounted for rather than going uncharged.
    #[tokio::test]
    async fn test_network_usage_is_charged_when_the_adapter_returns_an_error() {
        let grpc_channel =
            setup_adapter_mock(Err((Code::Unavailable, "adapter unavailable".to_string()))).await;
        let mut budget = RecordingTracker::with_deadline(MAX_RESPONSE_TIME);

        let reject =
            execute_mock_http_request(grpc_channel, &mut budget, CANISTER_HTTP_TIMEOUT_INTERVAL)
                .await
                .expect_err("the adapter returns an error");
        assert_eq!(reject.reject_code, RejectCode::SysTransient);
        assert_eq!(reject.message, "adapter unavailable");

        // No response was downloaded, but the attempt is charged for its time.
        assert_eq!(budget.network_usage.len(), 1);
        assert_eq!(budget.network_usage[0].0, NumBytes::from(0));
    }

    /// The adapter's own request timeout is a fatal reject, and the bytes the adapter
    /// downloaded until then are accounted for.
    #[tokio::test]
    async fn test_adapter_timeout_is_charged_and_reported_as_sys_fatal() {
        let downloaded_bytes = 1024;
        let grpc_channel = setup_adapter_mock(Ok(HttpsOutcallResult {
            metrics: Some(CanisterHttpAdapterMetrics { downloaded_bytes }),
            result: Some(https_outcall_result::Result::Error(CanisterHttpError {
                kind: CanisterHttpErrorKind::Timeout as i32,
                message: "Timeout expired".to_string(),
            })),
        }))
        .await;
        let mut budget = RecordingTracker::with_deadline(MAX_RESPONSE_TIME);

        let reject =
            execute_mock_http_request(grpc_channel, &mut budget, CANISTER_HTTP_TIMEOUT_INTERVAL)
                .await
                .expect_err("the adapter timed out");
        assert_eq!(reject.reject_code, RejectCode::SysFatal);
        assert_eq!(reject.message, "Timeout expired");

        assert_eq!(budget.network_usage.len(), 1);
        assert_eq!(budget.network_usage[0].0, NumBytes::from(downloaded_bytes));
    }

    /// A deadline below [`MAX_RESPONSE_TIME`] is one the request's allowance
    /// imposed, so exceeding it is a lack of cycles rather than a slow server —
    /// and the time it took to find that out is charged in full.
    #[tokio::test]
    async fn test_budget_imposed_deadline_is_charged_and_reported_as_insufficient_cycles() {
        let grpc_channel = setup_hanging_adapter_mock().await;
        let deadline = Duration::from_millis(50);
        assert!(deadline < MAX_RESPONSE_TIME);
        let mut budget = RecordingTracker::with_deadline(deadline);

        let reject =
            execute_mock_http_request(grpc_channel, &mut budget, CANISTER_HTTP_TIMEOUT_INTERVAL)
                .await
                .expect_err("the adapter never responds");
        assert_eq!(reject.reject_code, RejectCode::CanisterReject);
        assert_eq!(reject.message, "Insufficient cycles");

        // The elapsed time is capped at the deadline, which is exactly what a
        // timed-out attempt used.
        assert_eq!(budget.network_usage, vec![(NumBytes::from(0), deadline)]);
    }

    /// The request's own timeout ends the call as an exceeded deadline, not a lack of
    /// cycles, even if the allowance imposed a later deadline of its own.
    #[tokio::test]
    async fn test_request_timeout_is_charged_and_reported_as_deadline_exceeded() {
        let grpc_channel = setup_hanging_adapter_mock().await;
        let timeout = Duration::from_millis(50);
        let mut budget = RecordingTracker::with_deadline(MAX_RESPONSE_TIME / 2);

        let reject = execute_mock_http_request(grpc_channel, &mut budget, timeout)
            .await
            .expect_err("the adapter never responds");
        assert_eq!(reject.reject_code, RejectCode::SysTransient);
        assert_eq!(reject.message, "Deadline Exceeded");
        assert_eq!(budget.network_usage, vec![(NumBytes::from(0), timeout)]);
    }

    /// A request that has already timed out is not sent, so nothing is charged.
    #[tokio::test]
    async fn test_timed_out_request_is_not_sent() {
        let grpc_channel = setup_hanging_adapter_mock().await;
        let mut budget = RecordingTracker::with_deadline(MAX_RESPONSE_TIME);

        let reject = execute_mock_http_request(grpc_channel, &mut budget, Duration::ZERO)
            .await
            .expect_err("the request has timed out");
        assert_eq!(reject.reject_code, RejectCode::SysTransient);
        assert_eq!(reject.message, "Deadline Exceeded");
        assert!(budget.network_usage.is_empty());
    }

    /// A request whose time limit is below one millisecond is not sent, so nothing is
    /// charged, and it gets the reject that the source of the limit calls for.
    #[tokio::test]
    async fn test_request_with_a_time_limit_below_one_millisecond_is_not_sent() {
        // The allowance imposed the limit.
        let grpc_channel = setup_hanging_adapter_mock().await;
        let mut budget = RecordingTracker::with_deadline(Duration::ZERO);

        let reject =
            execute_mock_http_request(grpc_channel, &mut budget, CANISTER_HTTP_TIMEOUT_INTERVAL)
                .await
                .expect_err("the limit is below one millisecond");
        assert_eq!(reject.reject_code, RejectCode::CanisterReject);
        assert_eq!(reject.message, "Insufficient cycles");
        assert!(budget.network_usage.is_empty());

        // The request's timeout imposed the limit.
        let grpc_channel = setup_hanging_adapter_mock().await;
        let mut budget = RecordingTracker::with_deadline(MAX_RESPONSE_TIME);

        let reject =
            execute_mock_http_request(grpc_channel, &mut budget, Duration::from_micros(500))
                .await
                .expect_err("the limit is below one millisecond");
        assert_eq!(reject.reject_code, RejectCode::SysTransient);
        assert_eq!(reject.message, "Deadline Exceeded");
        assert!(budget.network_usage.is_empty());
    }

    /// The adapter ends the request at the request's timeout, which the client passes
    /// on, and the bytes it downloaded until then are accounted for.
    #[tokio::test]
    async fn test_adapter_enforced_request_timeout_is_charged_and_reported_as_deadline_exceeded() {
        let downloaded_bytes = 1024;
        let grpc_channel = serve_mock_adapter(DeadlineAdapter { downloaded_bytes }).await;
        let timeout = Duration::from_millis(50);
        let mut budget = RecordingTracker::with_deadline(MAX_RESPONSE_TIME / 2);

        let reject = execute_mock_http_request(grpc_channel, &mut budget, timeout)
            .await
            .expect_err("the adapter ends the request at its timeout");
        assert_eq!(reject.reject_code, RejectCode::SysTransient);
        assert_eq!(reject.message, "Deadline Exceeded");
        assert_eq!(
            budget.network_usage,
            vec![(NumBytes::from(downloaded_bytes), timeout)]
        );
    }

    /// The adapter ends the request at the deadline the allowance imposed, which the
    /// client passes on, and the bytes it downloaded until then are accounted for.
    #[tokio::test]
    async fn test_adapter_enforced_budget_deadline_is_charged_and_reported_as_insufficient_cycles()
    {
        let downloaded_bytes = 1024;
        let grpc_channel = serve_mock_adapter(DeadlineAdapter { downloaded_bytes }).await;
        let deadline = Duration::from_millis(50);
        let mut budget = RecordingTracker::with_deadline(deadline);

        let reject =
            execute_mock_http_request(grpc_channel, &mut budget, CANISTER_HTTP_TIMEOUT_INTERVAL)
                .await
                .expect_err("the adapter ends the request at the deadline");
        assert_eq!(reject.reject_code, RejectCode::CanisterReject);
        assert_eq!(reject.message, "Insufficient cycles");
        assert_eq!(
            budget.network_usage,
            vec![(NumBytes::from(downloaded_bytes), deadline)]
        );
    }

    fn build_mock_canister_http_request(
        request_id: u64,
        transform_method: Option<String>,
    ) -> CanisterHttpRequest {
        CanisterHttpRequest {
            id: CallbackId::from(request_id),
            context: CanisterHttpRequestContext {
                request: RequestBuilder::default()
                    .receiver(CanisterId::from(1))
                    .sender(CanisterId::from(1))
                    .build_arc(),
                url: "http://notused.com".to_string(),
                max_response_bytes: None,
                headers: Arc::new(Vec::new()),
                body: None,
                http_method: CanisterHttpMethod::GET,
                transform: transform_method.map(|method_name| {
                    Arc::new(Transform {
                        method_name,
                        context: vec![],
                    })
                }),
                time: UNIX_EPOCH,
                replication: Replication::FullyReplicated,
                pricing_version: PricingVersion::Legacy,
                refund_status: RefundStatus::default(),
                registry_version: RegistryVersion::from(1),
                subnet_size: NumberOfNodes::from(13),
                cost_schedule: CanisterCyclesCostSchedule::Normal,
            },
            socks_proxy_addrs: vec![],
            dispatch_time: UNIX_EPOCH,
        }
    }

    fn build_mock_canister_http_response_reject(
        request_id: u64,
        reject_code: RejectCode,
        reject_message: String,
    ) -> CanisterHttpResponse {
        CanisterHttpResponse {
            id: CallbackId::from(request_id),
            content: CanisterHttpResponseContent::Reject(CanisterHttpReject {
                reject_code,
                message: reject_message,
            }),
        }
    }

    fn build_mock_canister_http_response_success(
        request_id: u64,
        status: u128,
        headers: Vec<HttpHeader>,
        body: Vec<u8>,
    ) -> CanisterHttpResponse {
        CanisterHttpResponse {
            id: CallbackId::from(request_id),
            content: CanisterHttpResponseContent::Success(
                Encode!(
                    &ic_management_canister_types_private::CanisterHttpResponsePayload {
                        status,
                        headers: BoundedHttpHeaders::new(
                            headers
                                .into_iter()
                                .map(|HttpHeader { name, value }| {
                                    ic_management_canister_types_private::HttpHeader { name, value }
                                })
                                .collect()
                        ),
                        body,
                    }
                )
                .unwrap(),
            ),
        }
    }

    fn setup_system_query_mock() -> (
        TransformExecutionService,
        Handle<TransformExecutionInput, QueryExecutionResponse>,
    ) {
        let (service, handle) =
            tower_test::mock::pair::<TransformExecutionInput, QueryExecutionResponse>();

        let infallible_service = tower::service_fn(move |request: TransformExecutionInput| {
            let mut service_clone = service.clone();
            async move {
                Ok::<QueryExecutionResponse, std::convert::Infallible>({
                    service_clone
                        .ready()
                        .await
                        .expect("Mocking Infallible service. Waiting for readiness failed.")
                        .call(request)
                        .await
                        .expect("Mocking Infallible service and can therefore not return an error.")
                })
            }
        });
        (BoxCloneService::new(infallible_service), handle)
    }

    fn create_result_from_response(response: HttpsOutcallResponse) -> HttpsOutcallResult {
        HttpsOutcallResult {
            metrics: None,
            result: Some(https_outcall_result::Result::Response(response)),
        }
    }

    /// Test canister http client send/receive without transform.
    #[tokio::test]
    async fn test_client_happy_path() {
        // Define response from adapter. This should also be returned by the client.
        let adapter_body = "<html>
            <body>
            <h1>Hello, World!</h1>
            </body>
            </html>"
            .to_string()
            .as_bytes()
            .to_vec();
        let adapter_headers = vec![HttpHeader {
            name: "Content-Type".to_string(),
            value: "text/html; charset=utf-8".to_string(),
        }];

        // Adapter mock setup
        let response = HttpsOutcallResponse {
            status: 200,
            headers: adapter_headers.clone(),
            content: adapter_body.clone(),
        };
        let mock_grpc_channel = setup_adapter_mock(Ok(create_result_from_response(response))).await;

        // Asynchronous query handler mock setup. Does not serve any purpose in this test case.
        let (svc, mut handle) = setup_system_query_mock();

        tokio::spawn(async move {
            let (_, rsp) = handle.next_request().await.unwrap();
            rsp.send_response(Err(QueryExecutionError::CertifiedStateUnavailable));
        });

        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
        // Send request to client without any transform function specified.
        assert_eq!(
            client.send(build_mock_canister_http_request(420, None)),
            Ok(())
        );
        // Yield to execute the request on the client.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((response, payment_receipt)) => {
                    assert_eq!(
                        response,
                        build_mock_canister_http_response_success(
                            420,
                            200,
                            adapter_headers,
                            adapter_body
                        )
                    );
                    // Legacy pricing always produces an empty receipt.
                    assert_eq!(payment_receipt, CanisterHttpPaymentReceipt::default());
                    break;
                }
            }
        }
        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
    }

    /// Test case where adapter encounters an UNAVAILABLE  error in executing the http request.
    /// This should be reported as a transient error.
    #[tokio::test]
    async fn test_client_unavailable_adapter_response() {
        // Adapter mock setup.
        let mock_grpc_channel =
            setup_adapter_mock(Err((Code::Unavailable, "adapter unavailable".to_string()))).await;
        // Asynchronous query handler mock setup. Does not serve any purpose in this test case.
        let (svc, mut handle) = setup_system_query_mock();

        tokio::spawn(async move {
            let (_, rsp) = handle.next_request().await.unwrap();
            rsp.send_response(Err(QueryExecutionError::CertifiedStateUnavailable));
        });

        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        assert_eq!(
            client.send(build_mock_canister_http_request(420, None)),
            Ok(())
        );
        // Yield to execute the request on the client.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_reject(
                            420,
                            RejectCode::SysTransient,
                            "adapter unavailable".to_string()
                        )
                    );
                    break;
                }
            }
        }
    }

    /// The client stops waiting for an adapter that never responds at the request's
    /// effective deadline, counting from when the request was dispatched rather than
    /// created.
    #[tokio::test]
    async fn test_client_stops_at_request_deadline() {
        let mock_grpc_channel = setup_hanging_adapter_mock().await;
        let (svc, _handle) = setup_system_query_mock();
        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        // Created 10s before its deadline, but dispatched only 100ms before it, so it
        // gets 1.1s.
        let mut request = build_mock_canister_http_request(420, None);
        Arc::make_mut(&mut request.context.request).deadline =
            CoarseTime::from_secs_since_unix_epoch(10);
        request.dispatch_time = UNIX_EPOCH + Duration::from_millis(9_900);
        assert_eq!(client.send(request), Ok(()));

        let response = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match client.try_receive() {
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Ok((response, _payment_receipt)) => break response,
                }
            }
        })
        .await
        .expect("the request should end at its deadline");
        assert_eq!(
            response,
            build_mock_canister_http_response_reject(
                420,
                RejectCode::SysTransient,
                "Deadline Exceeded".to_string()
            )
        );
    }

    /// A transform queued with the query handler, and the sender of its result.
    type QueuedTransform = (
        TransformExecutionInput,
        tokio::sync::oneshot::Sender<QueryExecutionResponse>,
    );

    /// A client with room for one request, whose adapter answers right away and
    /// whose transforms are queued for the test to run, or not.
    async fn setup_client_with_queued_transforms() -> (
        CanisterHttpAdapterClientImpl,
        tokio::sync::mpsc::Receiver<QueuedTransform>,
    ) {
        let response = HttpsOutcallResponse {
            status: 200,
            headers: Vec::new(),
            content: Vec::new(),
        };
        let mock_grpc_channel = setup_adapter_mock(Ok(create_result_from_response(response))).await;
        let (queue, queued) = tokio::sync::mpsc::channel(2);
        let svc = BoxCloneService::new(service_fn(move |input: TransformExecutionInput| {
            let (result_tx, result_rx) = tokio::sync::oneshot::channel();
            queue.try_send((input, result_tx)).unwrap();
            async move {
                Ok::<QueryExecutionResponse, std::convert::Infallible>(result_rx.await.unwrap())
            }
        }));
        let client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            1,
            MetricsRegistry::default(),
            no_op_logger(),
        )
        .without_response_time_charge();
        (client, queued)
    }

    /// A request with a transform that gets 1.1s, as in
    /// `test_client_stops_at_request_deadline`.
    fn build_mock_request_with_deadline(request_id: u64) -> CanisterHttpRequest {
        let mut request =
            build_mock_canister_http_request(request_id, Some("transform".to_string()));
        Arc::make_mut(&mut request.context.request).deadline =
            CoarseTime::from_secs_since_unix_epoch(10);
        request.dispatch_time = UNIX_EPOCH + Duration::from_millis(9_900);
        request
    }

    /// Waits up to 5s for the client's next response.
    async fn receive_response(
        client: &mut CanisterHttpAdapterClientImpl,
    ) -> (CanisterHttpResponse, CanisterHttpPaymentReceipt) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match client.try_receive() {
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Ok(response) => break response,
                }
            }
        })
        .await
        .expect("the client should respond")
    }

    /// The client cancels a transform that hasn't started by the request's
    /// deadline, which frees the request's slot.
    #[tokio::test]
    async fn test_client_stops_waiting_for_transform_at_request_deadline() {
        let (mut client, mut queued) = setup_client_with_queued_transforms().await;
        assert_eq!(client.send(build_mock_request_with_deadline(420)), Ok(()));
        let (transform, _result_tx) = queued.recv().await.unwrap();
        assert!(matches!(
            client.send(build_mock_request_with_deadline(421)),
            Err(SendError::Full(_))
        ));

        let (response, _payment_receipt) = receive_response(&mut client).await;
        assert_eq!(
            response,
            build_mock_canister_http_response_reject(
                420,
                RejectCode::SysTransient,
                "Deadline Exceeded".to_string()
            )
        );
        // The query handler won't start it.
        assert!(!transform.start.claim());
        assert_eq!(client.send(build_mock_request_with_deadline(422)), Ok(()));
    }

    /// The client waits for a transform that has started by the request's
    /// deadline, and charges for it.
    #[tokio::test]
    async fn test_client_waits_for_transform_started_by_request_deadline() {
        let (mut client, mut queued) = setup_client_with_queued_transforms().await;
        let mut request = build_mock_request_with_deadline(420);
        request.context.pricing_version = PricingVersion::PayAsYouGo;
        request.context.refund_status.per_replica_allowance = 1_000_000_u128.into();
        assert_eq!(client.send(request), Ok(()));
        let (transform, result_tx) = queued.recv().await.unwrap();
        // The query handler starts it.
        assert!(transform.start.claim());

        // Finish the transform after the deadline.
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
        transform
            .instruction_observation
            .fetch_add(13_000, std::sync::atomic::Ordering::Relaxed);
        result_tx
            .send(Ok((
                Ok(WasmResult::Reply(b"transformed".to_vec())),
                UNIX_EPOCH,
            )))
            .unwrap();

        let (response, payment_receipt) = receive_response(&mut client).await;
        assert_eq!(
            response.content,
            CanisterHttpResponseContent::Success(b"transformed".to_vec())
        );
        // 13'000 instructions cost 1'000 cycles, and nothing else is charged.
        assert_eq!(payment_receipt.spent.get(), 1_000);
    }

    /// Test case where transformed response exceeds consensus limit.
    #[tokio::test]
    async fn test_client_transformed_limit() {
        // Adapter mock setup
        let response = HttpsOutcallResponse {
            status: 200,
            headers: Vec::new(),
            content: Vec::new(),
        };
        let mock_grpc_channel = setup_adapter_mock(Ok(create_result_from_response(response))).await;
        // Asynchronous query handler mock setup. Does not serve any purpose in this test case.
        let (svc, mut handle) = setup_system_query_mock();

        tokio::spawn(async move {
            let (req, rsp) = handle.next_request().await.unwrap();
            println!("{req:?}");
            rsp.send_response(Ok((
                Ok(WasmResult::Reply(vec![
                    0;
                    (MAX_CANISTER_HTTP_RESPONSE_BYTES
                        as usize)
                        + 1
                ])),
                current_time(),
            )));
        });

        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        assert_eq!(
            client.send(build_mock_canister_http_request(
                420,
                Some("transform".to_string())
            )),
            Ok(())
        );
        // Yield to execute the request on the client.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_reject(
                            420,
                            RejectCode::SysFatal,
                            format!(
                                "Transformed http response exceeds limit: \
                                {MAX_CANISTER_HTTP_RESPONSE_BYTES}"
                            )
                        )
                    );
                    break;
                }
            }
        }
    }

    /// A flexible outcall rejects transformed output that is not an
    /// `http_request_result`, while a non-flexible one returns it as it is.
    #[tokio::test]
    async fn test_client_rejects_invalid_flexible_transform_output() {
        for flexible in [false, true] {
            let response = HttpsOutcallResponse {
                status: 200,
                headers: Vec::new(),
                content: Vec::new(),
            };
            let mock_grpc_channel =
                setup_adapter_mock(Ok(create_result_from_response(response))).await;
            let (svc, mut handle) = setup_system_query_mock();
            tokio::spawn(async move {
                let (_, rsp) = handle.next_request().await.unwrap();
                rsp.send_response(Ok((
                    Ok(WasmResult::Reply(b"not candid".to_vec())),
                    current_time(),
                )));
            });

            let mut client = CanisterHttpAdapterClientImpl::new(
                tokio::runtime::Handle::current(),
                mock_grpc_channel,
                svc,
                100,
                MetricsRegistry::default(),
                no_op_logger(),
            );

            let mut request = build_mock_canister_http_request(420, Some("transform".to_string()));
            if flexible {
                request.context.replication = Replication::Flexible {
                    committee: std::collections::BTreeSet::new(),
                    min_responses: 1,
                    max_responses: 1,
                };
            }
            assert_eq!(client.send(request), Ok(()));
            let content = loop {
                match client.try_receive() {
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Ok((response, _payment_receipt)) => break response.content,
                }
            };

            match content {
                CanisterHttpResponseContent::Success(data) if !flexible => {
                    assert_eq!(data, b"not candid")
                }
                CanisterHttpResponseContent::Reject(reject) if flexible => {
                    assert_eq!(reject.reject_code, RejectCode::SysFatal);
                    assert!(
                        reject.message.starts_with(
                            "Transformed http response is not a valid http_request_result"
                        ),
                        "{}",
                        reject.message
                    );
                }
                content => panic!("flexible: {flexible}, unexpected content: {content:?}"),
            }
        }
    }

    /// Test case where adapter encounters an INVALID_ARGUMENT  error in executing the http request.
    /// This should be reported as a fatal error.
    #[tokio::test]
    async fn test_client_invalid_argument_adapter_response() {
        // Adapter mock setup. Return an INVALID_ARGUMENT error.
        let mock_grpc_channel = setup_adapter_mock(Err((
            Code::InvalidArgument,
            "adapter invalid argument".to_string(),
        )))
        .await;
        // Asynchronous query handler mock setup. Does not serve any purpose in this test case.
        let (svc, mut handle) = setup_system_query_mock();

        tokio::spawn(async move {
            let (_, rsp) = handle.next_request().await.unwrap();
            rsp.send_response(Err(QueryExecutionError::CertifiedStateUnavailable));
        });

        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        assert_eq!(
            client.send(build_mock_canister_http_request(420, None)),
            Ok(())
        );
        // Yield to execute the request on the client.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_reject(
                            420,
                            RejectCode::SysFatal,
                            "adapter invalid argument".to_string()
                        )
                    );
                    break;
                }
            }
        }
        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
    }

    /// Test client with a specified transform function.
    #[tokio::test]
    async fn test_client_no_op_transform() {
        let adapter_body = "<html>
            <body>
            <h1>Hello, World!</h1>
            </body>
            </html>"
            .to_string()
            .as_bytes()
            .to_vec();
        let adapter_headers = vec![HttpHeader {
            name: "Content-Type".to_string(),
            value: "text/html; charset=utf-8".to_string(),
        }];

        // Adapter mock setup.
        let response = HttpsOutcallResponse {
            status: 200,
            headers: adapter_headers.clone(),
            content: adapter_body.clone(),
        };
        let mock_grpc_channel = setup_adapter_mock(Ok(create_result_from_response(response))).await;
        // Asynchronous query handler mock setup. Does not serve any purpose in this test case.
        let (svc, mut handle) = setup_system_query_mock();

        let adapter_h = adapter_headers.clone();
        let adapter_b = adapter_body.clone();
        tokio::spawn(async move {
            let (_, rsp) = handle.next_request().await.unwrap();
            rsp.send_response(Ok((
                Ok(WasmResult::Reply(
                    Encode!(
                        &ic_management_canister_types_private::CanisterHttpResponsePayload {
                            status: 200_u128,
                            headers: BoundedHttpHeaders::new(
                                adapter_h
                                    .clone()
                                    .into_iter()
                                    .map(|HttpHeader { name, value }| {
                                        ic_management_canister_types_private::HttpHeader {
                                            name,
                                            value,
                                        }
                                    })
                                    .collect()
                            ),
                            body: adapter_b.clone(),
                        }
                    )
                    .unwrap(),
                )),
                current_time(),
            )));
        });

        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        // Specify a transform_method name such that the client calls the system query handler.
        assert_eq!(
            client.send(build_mock_canister_http_request(
                420,
                Some("transform".to_string())
            )),
            Ok(())
        );
        // Yield to execute the request on the client.
        // Expect unmodified adapter response.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_success(
                            420,
                            200,
                            adapter_headers,
                            adapter_body
                        )
                    );
                    break;
                }
            }
        }
        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
    }

    // Test case for system query rejection. The client should pass through the rejection received from the query handler.
    #[tokio::test]
    async fn test_client_transform_reject() {
        let adapter_body = "<html>
            <body>
            <h1>Hello, World!</h1>
            </body>
            </html>"
            .to_string()
            .as_bytes()
            .to_vec();
        let adapter_headers = vec![HttpHeader {
            name: "Content-Type".to_string(),
            value: "text/html; charset=utf-8".to_string(),
        }];

        // Adapter mock setup. Not relevant for client response in this test case.
        let response = HttpsOutcallResponse {
            status: 200,
            headers: adapter_headers.clone(),
            content: adapter_body.clone(),
        };
        let mock_grpc_channel = setup_adapter_mock(Ok(create_result_from_response(response))).await;
        // Asynchronous query handler mock setup. Does not serve any purpose in this test case.
        let (svc, mut handle) = setup_system_query_mock();

        tokio::spawn(async move {
            let (_, rsp) = handle.next_request().await.unwrap();
            rsp.send_response(Err(QueryExecutionError::CertifiedStateUnavailable));
        });

        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        // Specify a transform_method name such that the client calls the system query handler.
        assert_eq!(
            client.send(build_mock_canister_http_request(
                420,
                Some("transform".to_string())
            )),
            Ok(())
        );
        // Yield to execute the request on the client.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_reject(
                            420,
                            RejectCode::SysTransient,
                            QueryExecutionError::CertifiedStateUnavailable.to_string(),
                        )
                    );
                    break;
                }
            }
        }
        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
    }

    // Test that the instructions executed by a transform are recorded, and that
    // requests without a transform are not.
    #[tokio::test]
    async fn test_client_records_transform_instructions() {
        let response = HttpsOutcallResponse {
            status: 200,
            headers: vec![],
            content: vec![],
        };
        let mock_grpc_channel = setup_adapter_mock(Ok(create_result_from_response(response))).await;
        let (svc, mut handle) = setup_system_query_mock();

        // Report the executed instructions like the query handler does.
        tokio::spawn(async move {
            let (request, rsp) = handle.next_request().await.unwrap();
            request
                .instruction_observation
                .fetch_add(1_234_567, std::sync::atomic::Ordering::Relaxed);
            rsp.send_response(Ok((Ok(WasmResult::Reply(vec![])), current_time())));
        });

        let metrics_registry = MetricsRegistry::default();
        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            metrics_registry.clone(),
            no_op_logger(),
        );

        assert_eq!(
            client.send(build_mock_canister_http_request(420, None)),
            Ok(())
        );
        assert_eq!(
            client.send(build_mock_canister_http_request(
                421,
                Some("transform".to_string())
            )),
            Ok(())
        );
        // Yield to execute both requests on the client.
        let mut received = 0;
        while received < 2 {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok(_) => received += 1,
            }
        }

        assert_eq!(
            fetch_histogram_stats(&metrics_registry, "canister_http_transform_instructions"),
            Some(HistogramStats {
                count: 1,
                sum: 1_234_567.0
            })
        );
    }

    // Test that an oversized reject message is truncated (char-boundary-safe)
    // before being returned, so that what is priced and gossiped is bounded.
    #[tokio::test]
    async fn test_oversized_reject_message_is_truncated() {
        // Adapter mock setup. Not relevant; the transform produces the reject.
        let response = HttpsOutcallResponse {
            status: 200,
            headers: Vec::new(),
            content: Vec::new(),
        };
        let mock_grpc_channel = setup_adapter_mock(Ok(create_result_from_response(response))).await;
        let (svc, mut handle) = setup_system_query_mock();

        // 300 four-byte emoji (1200 bytes) followed by a single one-byte 'x'
        // (1201 bytes total). `ellipsize` keeps a prefix + "..." + suffix; the
        // trailing byte makes the total length not a multiple of 4 so that the
        // both suffix and prefix cut, fall *inside* an emoji.
        const PREFIX_PERCENTAGE: usize = 90;
        let oversized_message = format!("{}x", "😀".repeat(300));
        let oversized_len = oversized_message.len();
        assert!(oversized_len > MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES);

        // The exact byte offsets `ellipsize` cuts at.
        let budget = MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES - "...".len();
        let prefix_cut = MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES * PREFIX_PERCENTAGE / 100;
        let suffix_cut = oversized_len - (budget - prefix_cut);
        assert!(
            !oversized_message.is_char_boundary(prefix_cut),
            "prefix cut at byte {prefix_cut} must fall inside a multi-byte emoji"
        );
        assert!(
            !oversized_message.is_char_boundary(suffix_cut),
            "suffix cut at byte {suffix_cut} must fall inside a multi-byte emoji"
        );

        // The client must apply exactly this truncation before pricing the response.
        let expected_message = oversized_message
            .ellipsize(MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES, PREFIX_PERCENTAGE);
        tokio::spawn(async move {
            let (_, rsp) = handle.next_request().await.unwrap();
            rsp.send_response(Ok((
                Ok(WasmResult::Reject(oversized_message)),
                current_time(),
            )));
        });

        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            100,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        assert_eq!(
            client.send(build_mock_canister_http_request(
                420,
                Some("transform".to_string())
            )),
            Ok(())
        );
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    let CanisterHttpResponseContent::Reject(reject) = r.content else {
                        panic!("expected a reject response");
                    };
                    // Ellipsized exactly as the limit dictates: this pins the size
                    // and the ellipsize parameters.
                    assert_eq!(
                        reject.message, expected_message,
                        "reject message should be ellipsized to the allowed size"
                    );
                    assert!(reject.message.len() <= MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES);
                    assert!(reject.message.len() < oversized_len);

                    // Although both cuts fell inside an emoji (asserted above), the
                    // returned message is well-formed: no emoji was split. Every
                    // character retained on either side of the ellipsis is a whole
                    // emoji (plus the preserved trailing 'x' at the very end).
                    let (head, tail) = reject
                        .message
                        .split_once("...")
                        .expect("ellipsized message must contain the ellipsis");
                    assert!(
                        !head.is_empty() && head.chars().all(|c| c == '😀'),
                        "prefix must consist of whole emoji, got {head:?}"
                    );
                    assert!(
                        tail.strip_suffix('x')
                            .expect("trailing byte should be preserved")
                            .chars()
                            .all(|c| c == '😀'),
                        "suffix must be whole emoji followed by the trailing byte, got {tail:?}"
                    );
                    break;
                }
            }
        }
    }

    // Test client capacity. The capicity of the client is specified by the channel size.
    #[tokio::test]
    async fn test_client_at_capacity() {
        // Adapter mock setup. Not relevant for client response in this test case.
        let mock_grpc_channel =
            setup_adapter_mock(Err((Code::Unavailable, "adapter unavailable".to_string()))).await;
        // Asynchronous query handler mock setup. Does not serve any purpose in this test case.
        let (svc, mut handle) = setup_system_query_mock();

        tokio::spawn(async move {
            let (_, rsp) = handle.next_request().await.unwrap();
            rsp.send_response(Err(QueryExecutionError::CertifiedStateUnavailable));
        });

        // Create a client with a capacity of 2.
        let mut client = CanisterHttpAdapterClientImpl::new(
            tokio::runtime::Handle::current(),
            mock_grpc_channel,
            svc,
            2,
            MetricsRegistry::default(),
            no_op_logger(),
        );

        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
        assert_eq!(
            client.send(build_mock_canister_http_request(420, None)),
            Ok(())
        );
        assert_eq!(
            client.send(build_mock_canister_http_request(421, None)),
            Ok(())
        );
        // Make a request on a already full channel.
        assert_eq!(
            client.send(build_mock_canister_http_request(422, None)),
            Err(SendError::Full(build_mock_canister_http_request(422, None)))
        );

        // We must yield in order to allow the client to execute the request.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_reject(
                            420,
                            RejectCode::SysTransient,
                            "adapter unavailable".to_string()
                        )
                    );
                    break;
                }
            }
        }

        assert_eq!(
            client.send(build_mock_canister_http_request(423, None)),
            Ok(())
        );
        // We must yield in order to allow the client to execute the request.
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_reject(
                            421,
                            RejectCode::SysTransient,
                            "adapter unavailable".to_string()
                        )
                    );
                    break;
                }
            }
        }
        loop {
            match client.try_receive() {
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok((r, _payment_receipt)) => {
                    assert_eq!(
                        r,
                        build_mock_canister_http_response_reject(
                            423,
                            RejectCode::SysTransient,
                            "adapter unavailable".to_string()
                        )
                    );
                    break;
                }
            }
        }
        assert_eq!(client.try_receive(), Err(TryReceiveError::Empty));
    }

    // Test the maximum number of bytes allowed by consensus to represent the serialized HTTP response if no transform is specified.
    #[tokio::test]
    async fn test_max_response_size() {
        use ic_types::batch::MAX_CANISTER_HTTP_PAYLOAD_SIZE;
        use ic_types::canister_http::{
            MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH, MAX_CANISTER_HTTP_HEADER_NUM,
            MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE,
        };
        let mut headers: Vec<HttpHeader> = vec![];
        /*  We produce MAX_CANISTER_HTTP_HEADER_NUM headers of total size equal to MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE,
            where the i-th header's name and value each have the length n and the form:
              [8-byte binary encoding of i] [(n - 8) occurrences of the character 'x']
        */
        let n = MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE / (2 * MAX_CANISTER_HTTP_HEADER_NUM);
        assert!(n <= MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH);
        for i in 0..MAX_CANISTER_HTTP_HEADER_NUM {
            let h = format!("{:08}{}", i, "x".repeat(n - 8));
            headers.push(HttpHeader {
                name: h.clone(),
                value: h,
            });
        }
        let x = build_mock_canister_http_response_success(
            420,
            200,
            headers,
            vec![
                0;
                (MAX_CANISTER_HTTP_RESPONSE_BYTES as usize) - MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE
            ],
        );
        if let CanisterHttpResponseContent::Success(content) = x.content {
            // Subtract 50Kb for consensus overhead (CallbackID, Time, CanisterId, CanisterHttpResponseProof)
            assert!(content.len() <= MAX_CANISTER_HTTP_PAYLOAD_SIZE - 50 * 1024);
            assert!(
                content.len() as u64
                    <= MAX_CANISTER_HTTP_RESPONSE_BYTES + CANDID_OVERHEAD_RESERVE_BYTES,
                "encoding the largest allowed response overflows the \
                 {CANDID_OVERHEAD_RESERVE_BYTES}-byte Candid reserve: {} bytes encoded, from \
                 {MAX_CANISTER_HTTP_RESPONSE_BYTES} bytes of headers and body",
                content.len(),
            );
        } else {
            panic!("build_mock_canister_http_response_success should not return this case");
        }
    }
}
