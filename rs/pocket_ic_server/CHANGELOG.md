Before a release of the PocketIC server, copy the contents below into the CHANGELOG.md in the [PocketIC server repo](https://github.com/dfinity/pocketic/blob/main/CHANGELOG.md)!
=================================================================================================================================================================================
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).



## Unreleased



## 17.0.0 - 2026-12-21

### Changed
- Every round (executed by `/instances/<instance_id>/update/tick` or automatically on a live instance) certifies the state it produces,
  so that a synchronous update call (`/api/v3` or `/api/v4` call endpoint) processed in that round completes without another round.
- On a live instance without an artificial delay (`artificial_delay_ms` unset or zero), a round is executed as soon as an update call
  has been submitted through a call endpoint (`/api/v2`, `/api/v3`, or `/api/v4`) instead of after the (idle) delay of 100ms between rounds.
  With an artificial delay, rounds are still executed only after the artificial delay.
- Requests that find the instance busy and used to be retried with an exponential back-off (requests to the `/api/...` endpoints,
  topology requests, and dashboard requests) wait for their turn in the order in which they arrived (together with the rounds of a live instance).
  They fail with the status code 429 after waiting for 300 seconds, as before.
  Other requests (e.g., `/instances/<instance_id>/update/tick`) fail with the status code 409 (busy instance) also while such requests are waiting for their turn.
- In queries made through `/instances/<instance_id>/read/query`, the NNS delegation in the data certificate available
  to the canister only contains the canister ranges at `/subnet/<subnet_id>/canister_ranges` (the `/canister_ranges`
  subtree is pruned), as on the `/api/v2` query endpoint.
- A flexible HTTP outcall delivers responses up to 2,031,616 bytes (2 MiB − 64 KiB) in total rather than 2 MiB:
  it delivers fewer than `max_responses` responses where more would exceed that, and fails with `responses_too_large`
  once the smallest responses that would have to be delivered exceed it.
- An HTTP outcall made by a bounded-wait call to `http_request` or `flexible_http_request` times out one second
  after the call's deadline, or 60 seconds after the outcall was made if that comes first,
  instead of always 60 seconds after the outcall was made.
- If the TLS certificate or private key file of an HTTPS gateway (`https_config`) cannot be parsed,
  the error message is worded differently, e.g., `The private key file contained no keys` instead of `private key format not supported`.
- `sign_with_ecdsa` derives the RFC 6979 nonce from the message hash reduced modulo the group order of the key's curve,
  as RFC 6979 specifies. For a `message_hash` whose value is at least that order, the signature therefore differs
  from the one returned before (and still verifies); this concerns both secp256k1 and secp256r1 keys.
- Error responses that the HTTP gateway generates itself carry an `x-ic-error-cause` header with the error type
  (the `error_type` of a JSON error response), and an `x-ic-error-cause` header in a canister's HTTP response
  is passed on instead of being removed.
- The HTTP gateway checks each chunk of a long asset, i.e., of a canister's `206 Partial Content` response to a request
  without a `Range` header, against the chunk's `Content-Range` header: if the first chunk does not match, the gateway
  responds with `503 Service Unavailable` (error type `backend_http_gateway`); if a later chunk does not match
  or reports a different total length, the response body ends with an error.

### Fixed
- Crash of an instance with the `registry` ICP feature once the registry canister holds a value in chunks,
  i.e., a value of more than about 1.3 MB.
- Requests to the bitcoin and dogecoin adapters (fetching blocks and sending transactions) time out after 1 s instead of 50 ms,
  so that sending a transaction through the bitcoin or dogecoin canister is much less likely to fail spuriously on a loaded machine.
- A PocketIC instance no longer becomes permanently busy after the machine running the PocketIC server
  was suspended or hibernated.
- Stopping an HTTPS gateway (`https_config`) also closes its connections that are still in the TLS handshake,
  instead of keeping them open until the handshake completes or times out after 10 s.



## 16.1.0 - 2026-10-08

### Added
- Threshold ECDSA keys over the curve secp256r1: the PocketIC II and fiduciary subnets hold such a key with name `key_1`
  and the PocketIC test threshold keys subnet holds such keys with names `test_key_1` and `dfx_test_key`.



## 16.0.0 - 2026-09-01

### Added
- The endpoint `/instances/<instance_id>/update/mock_flexible_canister_http` to mock the responses of the committee nodes
  of a pending *flexible* canister HTTP outcall, i.e. one made through the `flexible_http_request` management canister endpoint.
- The endpoint `/instances/<instance_id>/read/get_canister_http` reports two additional fields for every pending canister HTTP
  outcall: `replication`, describing how the outcall is replicated across the nodes of its subnet (`FullyReplicated`,
  `NonReplicated`, or `Flexible` with the outcall's `total_requests`, `min_responses`, and `max_responses`), and
  `pricing_version`, reporting whether it is priced with the `Legacy` or the `PayAsYouGo` pricing model.
- Enabling beta features (the field `beta_features` of `icp_config` when creating an instance) now enables the
  `flexible_http_request` management canister endpoint on subnets that charge for HTTP outcalls; without beta features that
  endpoint is only available on subnets where HTTP outcalls are free (system subnets and subnets with a free cycles cost
  schedule). Beta features also enable the pay-as-you-go pricing model, which flexible outcalls are always priced with and
  which an `http_request` can select through its `pricing_version` field.

### Changed
- The endpoint `/instances/<instance_id>/auto_progress` (and creating an instance with automatic progress enabled)
  only returns after the certified time of the PocketIC instance has been updated for the first time.
- Mocked canister HTTP responses report the cycles their node actually spent on the outcall, instead of reporting no spend at
  all. This applies to `/instances/<instance_id>/update/mock_canister_http` and
  `/instances/<instance_id>/update/mock_flexible_canister_http`. The spend is derived from the size of the mocked response;
  unlike a real node, a mocked one is charged no response time, so what a mocked outcall costs does not depend on how fast the
  machine running the test is.
- Mocking a canister HTTP response whose reject message exceeds 1 KiB now fails. Such a response is not one any node could have
  reported.
- A node that cannot pay for gossiping its mocked reject reports an out-of-cycles reject instead of the mocked one, matching
  what a node of a real subnet does under pay-as-you-go pricing.



## 15.0.0 - 2026-06-26

### Added
- The endpoint `/instances/<instance_id>/update/delete_subnet` to delete a subnet (non-named subnets only: application, cloud engine, system, or verified application subnets).
  If a state directory is configured for the instance, the deleted subnet's state directory is removed from disk.

### Changed
- Canister IDs allocated to newly created canisters without a specified canister ID.



## 14.0.0 - 2026-05-26

### Added
- The endpoint `/instances/` takes an additional optional field `disable_ingress_validation` specifying that
  ingress validation is disabled for mainnet-like endpoints `/instances/<instance_id>/api/...` of the instance.
- Support for canister signatures produced by the ICP mainnet in mainnet-like endpoints `/instances/<instance_id>/api/...`.
- A new test threshold keys subnet kind (`TestThresholdKeys`): a new variant in `SubnetKind` and new fields in `SubnetConfigSet` and `ExtendedSubnetConfigSet`.
  It is an application subnet with 13 nodes holding threshold keys with names `test_key_1` and `dfx_test_key` for all supported algorithms (ECDSA, Schnorr, VetKd).
  Its canister range (`z474k-xiaaa-aaaao-qaaaa-cai` to `fxzgb-eaaaa-aaaao-7777q-cai`) matches the mainnet subnet `fuqsr-in2lc-zbcjj-ydmcw-pzq7h-4xm2z-pto4i-dcyee-5z4rz-x63ji-nae`.

### Changed
- The endpoints `/instances/<instance_id>/update/submit_ingress_message` and `/instances/<instance_id>/read/query`
  accept an additional optional field `sender_info` in the request body specifying additional information provided
  by the canister with which the sender principal is associated.
- The II and fiduciary subnets no longer hold threshold keys with names `test_key_1` and `dfx_test_key`; these keys are now exclusively held by the `TestThresholdKeys` subnet.



## 13.0.0 - 2026-03-23

### Added
- The endpoint `/instances/` takes an additional optional field `mainnet_nns_subnet_id` specifying that the NNS subnet should be created with the mainnet NNS subnet ID.
- The CLI option `--hard-ttl` to specify that the PocketIC server should perform a hard exit after the provided number of seconds since its launch.
- The HTTP gateway configuration (used in the `/http_gateway` endpoint and the `http_gateway_config` field of the `/instances/` endpoint)
  takes a new optional field `domain_custom_provider_local_file` specifying a path to a local file that maps custom domain names to canister IDs.
  The file format is one mapping per line: `<domain>:<canister-id>` (e.g., `my-app.example.com:rdmx6-jaaaa-aaaaa-aaadq-cai`).
- A new cloud engine subnet kind: a new variant in `SubnetKind` and a new field in `SubnetConfigSet` and `ExtendedSubnetConfigSet`.
- A new optional field to specify subnet admins in `SubnetSpec` and `SubnetConfig`.
  The field can only be set for application subnets and cloud engines on a "free" cost schedule (see below)!
- A new field to specify subnet cost schedule in `SubnetSpec` and `SubnetConfig`.
  The field can only be set to a non-default value for application subnets and cloud engines!
  Moreover, the field has to be set to the "free" cost schedule on cloud engines!

### Changed
- All subnets with mainnet canister ranges but the NNS subnet are always created with mainnet subnet IDs.
- The HTTP gateway skips authority validation (`--domain-skip-authority-validation`) when the `domains` field of the HTTP gateway
  configuration is not set (i.e., `null`/`None`), allowing requests from any domain to be served as long as the canister ID can be
  resolved from the request (e.g., via a subdomain or the `canisterId` query parameter). When `domains` is explicitly provided,
  authority validation is enforced and only requests matching the configured domains are accepted.



## 12.0.0 - 2026-01-23

### Added
- New CLI option `--mainnet-registry-version` to specify the mainnet registry version to use for fetching the mainnet routing table
  using the existing CLI option `--fetch-mainnet-routing-table`. Defaults to the latest registry version.

### Changed
- The CLI option `--fetch-mainnet-routing-table` to specify that the mainnet routing table should be fetched from the mainnet registry
  does not require a file path specified as `--mainnet-routing-table`.
- The field `blockmakers` in the argument of the endpoint `/instances/<instance_id>/update/tick`
  has been flattened into an optional vector of blockmakers per subnet.



## 11.0.0 - 2025-12-05

### Added
- New DELETE endpoint `/prune_graph/<state_label>/<op_id>` for pruning the result of a long-running operation.
  This endpoint should be called after successfully reading the result using the GET endpoint `/read_graph/<state_label>/<op_id>`.
  The `state_label` and `op_id` are returned by `ApiResponse::Started {state_label, op_id}`.
- New ICP features `bitcoin`, `dogecoin`, and `canister_migration` can be specified in the optional field `icp_features` in the argument of the endpoint `/instances/`.
- Support for Dogecoin: PocketIC server interacts with a `dogecoind` process listening at an address and port specified in a new optional field `dogecoind_addr` of the endpoint `/instances/`.
- The endpoint `/instances/<instance_id>/update/canister_snapshot_download` to download a canister snapshot to a given snapshot directory.
- The endpoint `/instances/<instance_id>/update/canister_snapshot_upload` to upload a canister snapshot from a given snapshot directory.
- New CLI option `--mainnet-routing-table` to specify a path to a JSON file containing the mainnet routing table (used to create canisters with mainnet canister IDs).
  The PocketIC server contains a hard-coded mainnet routing table used if this option is not provided.
- New CLI option `--fetch-mainnet-routing-table` to specify that the mainnet routing table should be fetched from the mainnet registry
  and written to the file path specified as `--mainnet-routing-table`.



## 10.0.0 - 2025-09-12

### Added
- The endpoint `/instances/<instance_id>/update/await_ingress_message` (execute rounds on the PocketIc instance until the message is executed):
  to fix a performance regression when using the two endpoints `/instances/<instance_id>/update/tick` and `/instances/<instance_id>/read/ingress_status` in a loop.
- The argument of the endpoint `/instances/` takes an additional optional field `icp_features` specifying ICP features (implemented by system canisters) to be enabled in the newly created PocketIC instance.
- The argument of the endpoint `/instances/` takes an additional optional field `incomplete_state` specifying if incomplete state (e.g., resulting from not deleting a PocketIC instance gracefully) is allowed.
- The argument of the endpoint `/instances/` takes an additional optional field `initial_time` specifying the initial timestamp of the newly created instance or
  if the new instance should make progress automatically, i.e., if PocketIC should periodically update the time of the instance to the real time and execute rounds on the subnets.
- The argument of the endpoint `/instances/` takes an optional field `icp_config` specifying which features not available on the ICP mainnet should be available
  in the newly created PocketIC instance (the field used to be called `nonmainnet_features` and be of a simple Boolean type before).
- The argument of the endpoint `/instances/` takes an additional optional field `http_gateway_config` specifying that an HTTP gateway with the given configuration
  should be created for the newly created instance.



## 9.0.3 - 2025-06-06

### Changed
- The endpoint `/instances/<instance_id>/auto_progress` sets the (certified) time of the PocketIC instance
  to the current system time before starting to execute rounds automatically.

### Removed
- The endpoint `/instances/<instance_id>/update/await_ingress_message`:
  use the two endpoints `/instances/<instance_id>/update/tick` and `/instances/<instance_id>/read/ingress_status`
  to execute a round and fetch the status of the update call instead.



## 9.0.2 - 2025-05-27

### Fixed
- Crash when creating a canister with a specified id on a PocketIC instance created from an existing PocketIC state.



## 9.0.1 - 2025-04-30

### Fixed
- Crash when creating multiple instances with the same subnet state directory simultaneously.



## 9.0.0 - 2025-04-23

### Added
- The `GET` endpoint `/instances/<instance_id>/auto_progress` that returns whether the automatic progress was enabled for the PocketIC instance.
- Support for VetKd if nonmainnet features are enabled on a PocketIC instance.

### Changed
- The II canister always belongs to the dedicated II subnet (the II canister used to belong to the NNS subnet if no II subnet was specified).
- The II subnet size to be 34 nodes as on the ICP mainnet.



## 8.0.0 - 2025-02-26

### Added
- New endpoint `/instances/<instance_id>/read/ingress_status` to fetch the status of an update call submitted through an ingress message.
  If an optional caller is provided, the status of the update call is known, but the update call was submitted by a different caller, then an error is returned.
- New endpoint `/instances/<instance_id>/update/set_certified_time` to set the current certified time on all subnets of the PocketIC instance.
- The endpoint `/instances/<instance_id>/update/tick` takes an argument optionally containing the blockmaker and failed blockmakers
  for every subnet used by the endpoint `node_metrics_history` of the management canister.

### Fixed
- Canisters created via `provisional_create_canister_with_cycles` with the management canister ID as the effective canister ID
  are created on an arbitrary subnet.

### Changed
- The response type `RawSubmitIngressResult` is replaced by `Result<RawMessageId, RejectResponse>`.
- The response types `RawWasmResult` and `UserError` in `RawCanisterResult` are replaced by `Vec<u8>` and `RejectResponse`.

### Removed
- The endpoint `/instances/<instance_id>/update/execute_ingress_message`:
  use the two endpoints `/instances/<instance_id>/update/submit_ingress_message` and `/instances/<instance_id>/update/await_ingress_message`
  to submit and then await an ingress message instead.



## 7.0.0 - 2024-11-13

### Added
- Support for IC Bitcoin API via the management canister if the bitcoin canister is installed as the bitcoin testnet canister
  (canister ID `g4xu7-jiaaa-aaaan-aaaaq-cai`) on the bitcoin subnet and configured with `Network::Regtest`
  and a `bitcoind` process is listening at an address and port specified in an additional argument
  of the endpoint `/instances/` to create a new PocketIC instance.
- New endpoint `/instances/<instance_id>/_/topology` returning the topology of the PocketIC instance.
- New CLI option `--log-levels` to specify the log levels for PocketIC server logs (defaults to `pocket_ic_server=info,tower_http=info,axum::rejection=trace`).
- New endpoint `/instances/<instance_id/read/get_controllers` to get the controllers of a canister.

### Fixed
- Renamed `dfx_test_key1` tECDSA and tSchnorr keys to `dfx_test_key`.

### Changed
- The PocketIC HTTP gateway routes requests whose paths start with `/_/` and for which no canister ID can be found
  directly to the PocketIC instance/replica (this only used to apply to requests for `/_/dashboard` independently
  of whether a canister ID could be found).
- Subnet ids can be specified in `SubnetSpec`s for all subnet kinds.
- The certified time of a round is only bumped by `1ns` if the time of the corresponding PocketIC instance did not increase since the last round.
- The endpoint `/instances/<instance_id>/update/set_time` returns an error if the time of a PocketIC instance is set into the past.
- Subnet sizes to match the subnet sizes on the ICP mainnet: II from 28 to 31 nodes, Fiduciary from 28 to 34 nodes.

### Removed
- The CLI option `--pid`: use the CLI option `--port-file` instead.



## 6.0.0 - 2024-09-12

### Added
- New CLI option `--ip-addr` to specify the IP address at which the PocketIC server should listen (defaults to `127.0.0.1`).
- New argument `ip_addr` of the endpoint `/http_gateway` to specify the IP address at which the HTTP gateway should listen (defaults to `127.0.0.1`).
- New GET endpoint `/http_gateway` listing all HTTP gateways and their details.
- Support for query statistics in the management canister.
- The argument of the endpoint `/instances/<instance_id>/auto_progress` becomes a struct with an optional field `artificial_delay_ms` specifying the minimum delay between consecutive rounds in auto progress mode.
- Support for verified application subnets: the record types `SubnetConfigSet` and `ExtendedSubnetConfigSet` contain a new field `verified_application` specifying verified application subnets;
  the enumeration type `SubnetKind` has a new variant `VerifiedApplication`.
- New endpoint `/instances/<instance_id>/api/v2/subnet/...` supporting the IC HTTP subnet read state requests.
- New endpoint `/api/v2/subnet` of the PocketIC HTTP gateway supporting the IC HTTP subnet read state requests.
- The argument of the endpoint `/instances/` takes an additional optional field `log_level` specifying the replica log level of the PocketIC instance.
- ECDSA support (IC mainnet-like): there are three ECDSA keys with names `dfx_test_key1`, `test_key_1`, and `key_1` on the II and fiduciary subnet.
- tSchnorr support (IC mainnet-like): there are three Schnorr keys with names `dfx_test_key1`, `test_key_1`, and `key_1` and algorithm BIP340 as well as three Schnorr keys with names `dfx_test_key1`, `test_key_1`, and `key_1` and algorithm Ed25519 on the II and fiduciary subnet. The messages to sign with tSchnorr must be of length 32 bytes.
- New endpoint `/_/dashboard` of the PocketIC HTTP gateway returning the dashboard of the underlying PocketIC instance or replica.
- The argument of the endpoint `/instances/<instance_id>/mock_canister_http_response` takes an additional field `additional_responses` to mock additional responses for a pending canister HTTP outcall;
  if non-empty, the total number of responses (one plus the number of additional responses) must be equal to the size of the subnet on which the canister making the HTTP outcall is deployed.

### Changed
- The argument `listen_at` of the endpoint `/http_gateway` has been renamed to `port`.
- The endpoint `/instances/<instance_id>/auto_progress` returns an error if the corresponding PocketIC instance is already in auto progress mode.

### Removed
- The option `--ready-file`: the PocketIC server is ready to accept HTTP connections once the port file (specified via `--pid` or `--port-file`) contains a line terminated by a newline character.



## 5.0.0 - 2024-07-22

### Added
- A new subnet is created on an existing PocketIC instance if a new canister is created with a specified mainnet canister ID that does not belong to any existing subnet's canister range.
- The argument of the endpoint `/http_gateway` takes an additional optional field `domains` specifying the domains at which the HTTP gateway is listening (default to `localhost`).
- The argument of the endpoint `/http_gateway` takes an additional optional field `https_config` specifying the TLS certificate and key. If provided, then an HTTPS gateway is started using that TLS certificate.
- A new endpoint `/instances/<instance_id>/read/topology` to retrieve the topology of the PocketIC instance. The topology contains a list of node IDs instead of subnet size which can be derived from the number of node IDs.
- New CLI option `--ready-file` to specify a file which is created by the PocketIC server once it is ready to accept HTTP connections.
- A new endpoint `/instances/<instance_id>/_/dashboard` serving a PocketIC dashboard.
- ECDSA support (IC mainnet-like): there are three ECDSA keys with names `dfx_test_key1`, `test_key_1`, and `key_1` on the II subnet.
- The argument of the endpoint `/instances/` to create a new PocketIC instance becomes a struct with three fields:
  the original argument of that endpoint is the field `subnet_config_set`, the new optional field `state_dir`
  specifies a directory in which the state of the PocketIC instance can be preserved across the PocketIC instance lifetime
  (that directory should be empty when specified as `state_dir` for the very first time), and the new optional field `nonmainnet_features`
  specifies if non-mainnet features (e.g., best-effort responses) should be enabled for the PocketIC instance.
  The topology contains a new field `subnet_seed` which is equal to the directory name of the directory in the `state_dir`
  storing the state of the corresponding subnet.
  The state directory (if specified) also contains a file `registry.proto` containing the current snapshot of the registry.
- Support for canister HTTP outcalls: endpoint `/instances/<instance_id>/get_canister_http` to retrieve pending canister HTTP outcalls
  and endpoint `/instances/<instance_id>/mock_canister_http_response` to mock a response for a pending canister HTTP outcall,
  the server produces responses for pending canister HTTP outcalls automatically in the auto-progress mode (started by calling the endpoint `/instances/<instance_id>/auto_progress`).
- New endpoint `/instance/<instance_id>/api/v3/canister/<effective_canister_id>/call` supporting a synchronous HTTP interface of the IC for update calls.
  Note that this endpoint might non-deterministically return a response with status code 202 and empty body (in this case, the status of the call
  must be polled at the endpoint `/instance/<instance_id>/api/v3/canister/<effective_canister_id>/read_state`).
  
### Fixed
- Executing a query call on a new PocketIC instance crashed the PocketIC server.



## 4.0.0 - 2024-04-30

### Added
- New endpoints `/instances/<instance_id>/auto_progress` and `/instances/<instance_id>/stop_progress` to make IC instances
  progress (updating time and executing rounds) automatically.
- New endpoints `/instances/<instance_id>/api/v2/...` supporting the HTTP interface of the IC as described
  by the [Interface Specification](https://internetcomputer.org/docs/current/references/ic-interface-spec).
- Breaking: New subnet specification allowing to set very high instruction limits for (asymptotic) benchmarking canister code.
- New endpoint `/read_graph/:state_label/:op_id` for polling on a long-running operation. The `state_label` and `op_id` are returned by `ApiResponse::Started{state_label, op_id}`.
- New CLI option `--port-file` to specify a file to which the PocketIC server port should be written.
- New endpoints `/http_gateway` and `/http_gateway/:id/stop` to start and stop an HTTP gateway.
- Breaking: DTS is enabled on a subnet based on a new field `dts_flag` in `SubnetSpec`.
- New endpoints `submit_ingress_message` (submit an ingress message without executing it) and `await_ingress_message` (execute rounds on the PocketIc instance until the message is executed).

### Fixed

- Potentially breaking: Subnet IDs are derived from the subnets' public keys by default.
- Potentially breaking: The time of every subnet advances by 1ns before every round execution to make sure the subnet time is strictly increasing in every round.



## 3.0.1 - 2024-02-14

### Fixed
- Traps in tECDSA calls due to malformed tECDSA public key.
- Server rejects jsons containing unimplemented variants of `SubnetStateConfig`.
- The `inspect_message` method no longer panics when call is rejected.



## 3.0.0 - 2024-02-06

### Added
- New endpoint `/api.json` that serves an OpenAPI documentation of the PocketIC server.
- Instances can be created from existing NNS state.

### Changed
- Breaking: The create_instance endpoint accepts an ExtendedSubnetConfigSet, which allows more options. 

### Fixed
- Canister inspect message errors when executing ingress messages are returned as canister execution results rather than request errors.
- Subnets agree on which subnet id is the NNS subnet id. Fixes the problem where a canister installation via CMC directly would fail. 



## 2.0.1 - 2023-11-23

### Fixed
- Fixed a bug where `get_subnet()` would return results for non-existent canisters, causing `canister_exists()` to return `true` for non-existent canisters in client libraries
- Fixed a bug related to `PocketIc`s internal time being set to the current time, which lead to non-deterministic behavior


### Changed
- Cycles consumption is now more appropriately scaled according to the size of the subnet



## 2.0.0 - 2023-11-21

### Added
- Support for multiple subnets
- Support for cross-subnet canister calls
- Improved support to start the PocketIC server from the command line:
    - Ability to start the server without any flags
    - Use `-p or --port` to specify a port where the server should listen
    - Use `--ttl` to specify for how long the server should be running before it shuts down
    - `--pid` flag is no longer required and discouraged to use from the command line
- Improved logging support:
    - Use the `POCKET_IC_LOG_DIR` environment varible to specify where to store logs
    - Use the environment variable `POCKET_IC_LOG_DIR_LEVELS=trace` to specify the log level of the logs that are written to the log file
- `read/pub_key` endpoint to retrieve the public key of a subnet
- `read/get_subnet` endpoint to retrieve the subnet id of a canister

### Changed
- POST `instances/` endpoint requires a subnet config 
- POST `instances/` endpoint returns a toplogy of the instance
- `/read/query` and `/update/execute_ingress_message` require an `effective_principal` field

### Removed
- Checkpointing
- `read/canister_exists` endpoint (superseded by `read/get_subnet`)
- `read/root_key` endpoint (superseded by `read/pub_key`)



## 1.0.0 - 2023-10-12

### Added
- Blocking REST-API: Encode IC-call in endpoint, not in body



## 0.1.0 - 2023-08-31

### Added
- Blocking API to make IC-calls to a PocketIC server
