# Changelog

Proposals before 2025 are NOT listed in here, because this process was
introduced later. (We could back fill those later though.)

The process that populates this file is described in
`rs/nervous_system/changelog_process.md`. In general though, the entries you see
here were moved from the adjacent `unreleased_changelog.md` file.


INSERT NEW RELEASES HERE


# 2026-12-11: Proposal 145683

http://dashboard.internetcomputer.org/proposal/145683

## Added

* The `approve_add_node` method. A node operator can approve a node ID with it. Approvals are kept
  for one hour. They have no effect yet.

## Changed

* When a subnet is split, the subnet being split (the source subnet) is now assigned a fresh range of
  canister IDs, just like the newly created subnet. This does not change externally visible behaviour.


# 2026-12-04: Proposal 145269

http://dashboard.internetcomputer.org/proposal/145269

## Changed

* `add_node` accepts SEV-SNP attestation reports from AMD EPYC Turin CPUs with models 0x12 to 0x1F, as
  it already did for models 0x00 to 0x11.

## Removed

* The `update_node_operator_config_directly` method. It let a node provider reassign one of its
  node operators to another node provider without an NNS proposal. It has never been used on
  mainnet. Changing a node operator's node
  provider now always requires an `UpdateNodeOperatorConfig` proposal.


# 2026-11-27: Proposal 145079

http://dashboard.internetcomputer.org/proposal/145079

## Added

* Enabled subnet splitting: the `split_subnet` endpoint, called by `SplitSubnet` proposals, now
  splits a subnet instead of rejecting every request.

## Changed

* The invariant requiring that every subnet's `CatchUpPackageContents` record has a `cup_type` set
  now also requires that `cup_type` is decodable.

## Fixed

* Creating or splitting off a subnet no longer reuses the canister IDs of a deleted subnet. A
  deleted subnet's ranges are removed from the routing table, so a new subnet used to receive
  exactly the same canister IDs whenever the deleted subnet had held the last range. The registry
  now stores a `CanisterIdAllocation` record (key `canister_id_allocation`) such that no canister
  index at or above its `next_unallocated_canister_index` has ever been allocated to a subnet, and
  new ranges start at or above it. The upgrade backfills the record from the full history of the
  routing table.


# 2026-11-24: Proposal 144971

http://dashboard.internetcomputer.org/proposal/144971

Just a maintenance release, i.e. no new features or fixes. This upgrade just
makes sure that the code we have in production is not too far behind what's in
master.


# 2026-11-16: Proposal 144845

http://dashboard.internetcomputer.org/proposal/144845

## Removed

* The deprecated `height`, `time` and `state_hash` fields of `CatchUpPackageContents`. Where
  applicable, their equivalents are now found in `cup_type`: a `CupType::Recovery` record carries
  them in its `RecoveryArgs`, and the height of a `CupType::Genesis` CUP is always 0.

## Security

* `update_node_operator_config_directly` no longer lets a node provider hand one of its node
  operators to an arbitrary principal. The new node provider must already be the node provider of
  some node operator record, i.e. a principal the NNS introduced through an `AddNodeOperator` or
  `UpdateNodeOperatorConfig` proposal. Assigning a node operator to a brand-new node provider now
  requires an `UpdateNodeOperatorConfig` proposal. Previously, a node provider could move a node
  operator to any principal it chose, and back again, without any NNS involvement, which affects
  which node provider a day's node performance is attributed to for node rewards.


# 2026-10-23: Proposal 144562

http://dashboard.internetcomputer.org/proposal/144562

## Added

* Enforce that every `hostos_version_id` matches its `HostosVersionRecord`'s registry key.

## Changed

* The engine controller canister may now set the state limits in `UpdateSubnet`'s `resource_limits`
  (`maximum_state_size`, `maximum_state_delta`) on CloudEngine subnets. A limit it leaves unset keeps
  its current value instead of being reset, and the query limits remain governance-only.

* `UpdateSubnet` can now enable SEV on an existing subnet, not only at subnet creation. Disabling SEV
  is still rejected, and enabling it only succeeds if the subnet's nodes all have a chip ID and its
  GuestOS version has launch measurements, as the SEV invariants demand.
* `replica_version_id` on `ReplicaVersionRecord` is no longer optional in code.
  Setting this field has been mandatory for some time, and any previous records
  with unset values have been backfilled.


# 2026-10-09: Proposal 144310

http://dashboard.internetcomputer.org/proposal/144310

No new features or fixes. Just a maintenance release. New feature code (for
subnet splitting) is present, but dormant, not active, per feature flag.


# 2026-10-02: Proposal 144199

http://dashboard.internetcomputer.org/proposal/144199

## Added

* A subnet-split request will now fail if a concurrent call modified the `StandardEngineReplicaVersionRecord`
  while the fresh key material was being generated for the splitting subnet.

* A subnet-split request whose source subnet is a cloud engine that derives its replica version from the
  `StandardEngineReplicaVersionRecord` will now be rejected while a deployment of a new replica version is
  in progress. This guarantees that both subnets run the same replica version after the split.

* Invariant requiring that every elected GuestOS and HostOS version ID is well-formed, i.e. that it consists
  only of alphanumeric characters, dots, dashes and underscores.  Such IDs are what `ReplicaVersion` and
  `HostosVersion` accept, so until now, it was possible to elect a version that consumers could not read
  back out of the Registry.

* `secp256r1` as a variant of `EcdsaCurve`, so a chain key config may now name a NIST P-256
  ECDSA key. It is reachable through `create_subnet` and `update_subnet`, and a subnet accepting
  it still needs the key itself to be generated and enabled by separate proposals.

* `merge_subnets` endpoint, callable through a `MergeSubnets` proposal. It merges a subnet into
  another subnet: in the routing table, reassigns all canister ranges hosted by the source subnet
  to the destination subnet. Only the routing table is updated: neither subnet record is modified
  and the source subnet is not deleted.

* Newly created `CatchUpPackageContents` records with CUP type `CupType::Genesis` will not contain a `height`
  field anymore. You can (and should) assume that the height for `Genesis` CUPs is always 0.

* Invariant requiring that every subnet's `CatchUpPackageContents` record has a `cup_type` set.

* One-time post-upgrade migration backfilling `cup_type` on every `CatchUpPackageContents` record
  that has none. A record whose legacy `height`, `time` and `state_hash` fields are all unset is
  stamped as `CupType::Genesis`. Any other record is stamped as `CupType::Recovery`, which keeps those
  legacy values.

## Changed

* The maximum size of a single atomic registry mutation (`MAX_CHUNKABLE_ATOMIC_MUTATION_LEN`) is raised from
  10 MiB to 13 MiB. Many Registry data migrations (one-time mutations during `post_upgrade`) piled up, due to a
  slower than usual upgrade cadence, and together they amount to a single mutation of about 12 MB on mainnet state.

* `update_subnet` now also lets the engine controller canister set `cooling_down` on a cloud engine
  subnet. The engine controller's scope is thus `subnet_admins`, `is_halted` and `cooling_down`;
  every other field remains rejected for that caller.

* `UpdateStandardEngineReplicaVersion` can now start a new deployment after the previous one has been
  fully rolled back (`deployment_progress == 0.0`), not just after it has been fully rolled forward
  (`deployment_progress == 1.0`).


# 2026-08-28: Proposal 143737

http://dashboard.internetcomputer.org/proposal/143737

## Added

* `cooling_down` field in `SubnetRecord`, settable via `UpdateSubnetRecord` proposals. See
  `ic_replicated_state::SubnetTopology::cooling_down` for the exact semantics. The field must not
  be set on mainnet before the replica version rejecting ingress messages to cooling down subnets
  has been rolled out to all subnets.


# 2026-08-21: Proposal 143659

http://dashboard.internetcomputer.org/proposal/143659

## Added

* Invariant requiring that SEV-enabled subnets may only run a GuestOS version that has
  `guest_launch_measurements`.

## Changed

* `deploy_guestos_to_all_subnet_nodes` now accepts a blank `replica_version_id`
  for Cloud Engines, provided a `StandardEngineReplicaVersionRecord` exists.
  This is how a Cloud Engine that pins a version goes back to following the
  standard engine version. Previously, only engine *creation* could leave
  `replica_version_id` blank, because this endpoint required the version to be
  elected, and a blank version never is.


# 2026-08-14: Proposal 143579

http://dashboard.internetcomputer.org/proposal/143579

## Added

Add a `replica_version_id` to `ReplicaVersionRecord`s, and backfill with a data migration.

## Changed

* Guest launch measurements are now required (when electing a new GuestOS version).

## Removed

The `blessed_replica_versions` record has been removed.


# 2026-08-07: Proposal 143409

http://dashboard.internetcomputer.org/proposal/143409

## Added

* Added `maximum_query_instructions` and `maximum_query_walltime_seconds` fields to the
  subnet record's `ResourceLimits`, allowing the query instruction limit and the maximum query
  wall-clock time to be configured per subnet via `create_subnet` and `update_subnet`.
  `maximum_query_instructions` applies both to a single (non-composite) query method execution
  and to the total across a composite query call graph; `maximum_query_walltime_seconds`
  bounds the wall-clock time a query (including a composite query call graph) may run. For each,
  a value of `0` (or unset) means the replica's default is used.

## Changed

* Cloud Engines are now allowed to have blank `replica_version_id` (in their
  `SubnetRecord`). In this case, `StandardEngineReplicaVersionRecord` is used to
  determine the Cloud Engine's replica version.


# 2026-07-31: Proposal 143259

http://dashboard.internetcomputer.org/proposal/143259

## Fixed

* `do_split_subnet` - don't assume that all the registry entries exist when checking whether the
  entries changed across await point


# 2026-07-24: Proposal 143074

http://dashboard.internetcomputer.org/proposal/143074

New code for blank replica_version_id is not active yet. Therefore, this is
"just a maintenance" release.


# 2026-07-17: Proposal 142937

http://dashboard.internetcomputer.org/proposal/142937

## Added

* A new method: update_standard_engine_replica_version. As usual, only callable
  by Governance, and so far, Governance does not call this, so this code is for
  all practical purposes not active yet, but the entry point is visible in
  registry.did now.


# 2026-07-10: Proposal 142805

http://dashboard.internetcomputer.org/proposal/142805

## Changed

* `delete_subnet` may now delete any non-System subnet, lifting the previous
  restriction to `CloudEngine` subnets. Authorization by subnet type:
  System subnets (e.g. the NNS) may never be deleted; the engine controller
  canister may only delete `CloudEngine` subnets; governance may delete any
  non-System subnet.


# 2026-07-03: Proposal 142680

http://dashboard.internetcomputer.org/proposal/142680

## Changed

* A hardcoded allowlist of trusted node providers is now granted elevated
  (10x) node operator and node provider rate limits. The elevated limits apply
  to all node operator operations (node add/remove and the direct node config
  updates), mirroring the scope of the standard node operator rate limiter.
  This is a temporary measure to allow these providers to onboard nodes in bulk
  (e.g. on-demand cloud provisioning). All other node providers remain subject
  to the standard limits, and the per-IP `add_node` rate limit continues to
  apply to everyone.
* `change_subnet_membership` may now be called by the engine controller canister
  in addition to the governance canister. When invoked by the engine controller,
  the target subnet must be of type `CloudEngine`; governance retains
  unrestricted access to any subnet.


# 2026-06-26: Proposal 142586

http://dashboard.internetcomputer.org/proposal/142586

## Added

* The firewall rule endpoints (`add_firewall_rules`, `remove_firewall_rules`, and
  `update_firewall_rules`) now accept a new `cloud_engines` scope
  (`FirewallRulesScope::CloudEngines`). Firewall rules registered under this scope are
  applied by assigned cloud engine nodes.

## Changed
* Tightened chain-key config validation and invariants:
  `pre_signatures_to_create_in_advance` must be non-zero for keys that require pre-signatures,
  and must be `None` for keys that do not.

## Removed
* Removed the completed `fix_vetkd_pre_signatures_field` post-upgrade data migration and its
  migration-specific unit test.
* The `BlessedReplicaVersions` list is no longer updated with changes to elected versions.


# 2026-06-19: Proposal 142453

http://dashboard.internetcomputer.org/proposal/142453

##  Changed

* Temporarily bypass the per-operator `max_rewardable_nodes` quota check in
  `add_node` for node reward types `type4.1` through `type4.4`. Instead of the
  configured quota, these types are subjected to a single high sentinel cap
  (`EXCESSIVE_NUMBER_OF_TYPE_4_NODES`, currently 1000 per node operator),
  chosen to be well above any realistic per-operator deployment while still
  preventing runaway registrations. `type4.5` is explicitly excluded and
  remains subject to the standard `max_rewardable_nodes` quota.

  Motivation: node providers are starting to deploy gen4 hardware now, but the
  reward canister currently still treats `type4.5` rewards as `type1.1`, which
  means we cannot yet meaningfully size `max_rewardable_nodes` quotas for the
  `type4.x` family. Enforcing the quota in the meantime would block legitimate
  gen4 onboarding. The quota check will be restored once the reward-side
  handling of `type4.5` is fixed (see CLO-15).


# 2026-06-12 : Proposal 142265

http://dashboard.internetcomputer.org/proposal/142265

## Changed

* The `update_subnet` and `deploy_guestos_to_all_subnet_nodes` endpoints can now
  also be called by the engine controller canister
  (`si2b5-pyaaa-aaaaa-aaaja-cai`) in addition to the governance canister. When
  invoked by the engine controller, both endpoints are restricted to acting on
  `CloudEngine` subnets only — any attempt to target a subnet of a different
  type is rejected. Calls from the governance canister are unaffected and may
  still target subnets of any type.


# 2026-06-05: Proposal 142129

http://dashboard.internetcomputer.org/proposal/142129

## Added

* Added a new endpoint `set_default_initial_dkg_subnet` to the registry
  canister, which sets (or removes, if `subnet_id` is `null`) the registry key
  `default_initial_dkg_subnet_id`. When set, `SetupInitialDKG` management
  canister calls that do not specify a subnet id explicitly are routed to the
  configured subnet instead of the calling subnet (NNS).

* Added an optional `subnet_admins` field to `UpdateSubnetPayload`, allowing NNS
  proposals to set, replace, or clear the list of admins of a subnet. `None`
  leaves the existing list unchanged; `Some(vec![])` clears it; `Some(vec![..])`
  replaces it.

* Added `vcpu_type` to `GuestLaunchMeasurementMetadata` to record the virtual
  CPU type used for a guest launch measurement.

* Added a new endpoint `get_subnet` to the registry canister, returning the
  subnet record of a given subnet.

## Changed

* One-time post-upgrade migration converting the reward type of 100 currently
  unassigned nodes from `type1.1` to `type4.5`. The migration only mutates nodes
  whose reward type is still `type1.1`, so it is idempotent across upgrades.

* The `create_subnet` and `delete_subnet` endpoints can now be called by the
  engine controller canister (`si2b5-pyaaa-aaaaa-aaaja-cai`) in addition to the
  governance canister.

* **SEV on existing subnets:** Reverted — `sev_enabled` can once again only be
  set at subnet creation; any update_subnet proposal that would change the
  effective `sev_enabled` value (in either direction, including via wholesale
  `features` replacement with `sev_enabled` left unset) is rejected.

* Moved the max-10 cap on `subnet_admins` from a check local to
  `update_subnet_admins` into a registry invariant, so the cap is now enforced
  uniformly on every mutation that touches a subnet record.


# 2026-05-08: Proposal 141739

http://dashboard.internetcomputer.org/proposal/141739

## Added
* Added an optional field `initial_dkg_subnet_id` to `SplitSubnetPayload` and `FulfillSubnetRentalRequest`,
  which allows the proposer to choose which subnet should be responsible for generating the initial key
  material of the split or rented subnet.

## Changed
* Updated the response text of some failed registry mutations. "Blessed" -> "Elected".


# 2026-04-25: Proposal 141566

http://dashboard.internetcomputer.org/proposal/141566

## Added

* Added an optional field `initial_dkg_subnet_id` to `CreateSubnetPayload` and `RecoverSubnetPayload`
  which, when present, determines the subnet to which the resulting `SetupInitialDKG` management
  canister call should be routed.
* Added type4.1 through type4.5 node reward types for cloud-engine sub-variants.


# 2026-04-06: Proposal 141243

http://dashboard.internetcomputer.org/proposal/141243

## Added

* New invariant ensuring that cloud engines contain only nodes with `type4` reward type and that
  non-cloud engines do not contain any nodes with `type4` reward type.


# 2026-03-27: Proposal 141091

http://dashboard.internetcomputer.org/proposal/141091

## Added

* Subnet deletion endpoint. Limited to CloudEngine subnets. 
* Implemented the `do_split_subnet` method
* Added an optional field `maximum_state_delta` to `ResourceLimits` in `CreateSubnetPayload` which, when present,
  sets a soft limit on the maximum (replicated) state *delta* (kept in main memory) in bytes.
* Added an optional field `resource_limits` to `UpdateSubnetPayload` which, when present,
  sets all subnet resource limits to the provided values.


# 2026-03-20: Proposal 140960

http://dashboard.internetcomputer.org/proposal/140960

## Added
* Added an optional field `resource_limits` to `CreateSubnetPayload` which, when present,
  sets limits on resource usage (e.g., disk usage) of the created subnet.

* Rate limit the number of subnet admin updates that can happen for a subnet.

### Node operator migration

Node providers can now migrate nodes from one node operator to another within the same data center without reinstalling nodes or disrupting subnet membership. The source and destination node operators must belong to the same node provider.

If the destination node operator does not yet exist, it is created automatically, effectively allowing a node provider to rotate to a fresh node operator identity.

## Changed

* During node registration, IDKG keys now must be generated and provided by the replica. Previously these keys were optional.


# 2026-03-13: Proposal 140861

http://dashboard.internetcomputer.org/proposal/140861

## Added

* Adding support for recalling replica versions for subnets.
* CloudEngines can have a Free cycles cost schedule. 
* **SEV invariant:** Enforced that SEV-enabled subnets contain only SEV-enabled nodes (i.e., nodes with a chip ID in their node record).
* New invariant to check that subnet admins can be non-empty only for rented subnets.
* New endpoint to update the subnet admins field in the SubnetRecord.

## Changed

* **SEV on existing subnets:** Enabled SEV activation for existing subnets. Once enabled, SEV cannot be disabled.


# 2026-03-07: Proposal 140777

http://dashboard.internetcomputer.org/proposal/140777

## Added

* Adding support for recalling replica versions for subnets.


# 2026-02-27: Proposal 140599

http://dashboard.internetcomputer.org/proposal/140599

## Added

* Added an optional field `max_ingress_bytes_per_block` to `CreateSubnetPayload` and
`UpdateSubnetPayload` which, when present, will set a limit on how big the ingress payload can be in
blocks produced by the created/updated subnet.


# 2026-02-20: Proposal 140510

http://dashboard.internetcomputer.org/proposal/140510

## Added

* Add type4 node reward type for Cloud Engine nodes.
* Invariant about cycles cost schedule and subnet types allowing only application subnets to be put on "Free" schedule.
* New subnet admins field in the SubnetRecord.


# 2026-02-11: Proposal 140316

http://dashboard.internetcomputer.org/proposal/140316

## Added

* Enabling direct node swapping feature on all subnets for all node operators.

## Fixed

* When performing `RemoveNodes`, generate 1 update mutation per node operator key. Before this change, a single node operator record would be changed multiple times in a single version if the remove nodes proposal removed multiple nodes from the same node operator, which caused confusion. This bug resulted in incorrect tracking of node operator allowance depending on how they are fetched from the registry (given the different implementations in the registry utility functions).


# 2026-01-16: Proposal 140014

http://dashboard.internetcomputer.org/proposal/140014

## Changed

* Promoted the check for empty SEV measurements in replica versions from a check on proposals, to an invariant of the registry.

* When performing subnet creation, subnet update, or subnet recovery, it is now mandatory to omit the `KeyConfig`'s `pre_signatures_to_create_in_advance` field for keys that do not have pre-signatures. Currently only vetKD keys do not have pre-signatures (unlike Ecdsa/Schnorr keys).

  This is a *breaking* change because setting the `pre_signatures_to_create_in_advance` field for vetKD keys is no longer allowed. However, only governance proposals are affected, which are typically constructed via ic-admin, which was adapted to behave correctly.

## Fixed

* Migrate vetKD chain keys in specific subnets: change the chain key config's `pre_signatures_to_create_in_advance` field from `Some(0)` to `None` to align with the correct representation for keys that do not have pre-signatures


# 2026-01-09: Proposal 139941

http://dashboard.internetcomputer.org/proposal/139941

## Fixed

* Display correct error message for node swaps in case of rate limit errors


# 2025-12-05: Proposal 139679

http://dashboard.internetcomputer.org/proposal/139679

## Changed

* When performing subnet creation, subnet update, or subnet recovery, it is now allowed to omit the `KeyConfig`'s `pre_signatures_to_create_in_advance` field for keys that do not have pre-signatures. Currently only vetKD keys do not have pre-signatures (unlike Ecdsa/Schnorr keys). When the field is omitted, it is automatically set to zero.

### Fixed

* Repair a handful or so of broken node operator records.


# 2025-11-28: Proposal 139576

http://dashboard.internetcomputer.org/proposal/139576

## Added

### Node Swaps

All node operators can now swap nodes on non-system subnets; later, swapping will be enabled on all subnets.

### Other

* Temporary logging for when add_node traps.

* Migration Swiss subnet Node Operators max_rewardable_nodes to btreemap! {"type3.1" => 1} as requested by
  Alexander Ufimtsev.


# 2025-11-14: Proposal 139405

http://dashboard.internetcomputer.org/proposal/139405

## Added

### Node Swaps

DFINITY's node operators can now swap nodes on non-system subnets; later, swapping nodes will gradually become available to all node operators.


# 2025-11-07: Proposal 139312

http://dashboard.internetcomputer.org/proposal/139312

## Changed

* `max_rewardable_nodes` is used to limit the number of nodes that
   a node provider can have in the system instead of `node_allowance`.
   The main differences between these are

    1. In the new way, each type of node has a separate limit.

    2. The old way kept track of how many AVAILABLE slots there are.
       The new way specifies how many slots there are IN TOTAL,
       regardless of whether those slots are currently used.

##  Added

* Added rate limiting for add_node based on IP address.


# 2025-10-31: Proposal 139210

http://dashboard.internetcomputer.org/proposal/139210

## Changed

* Allow unassigned nodes to have nonempty ssh_node_state_write_access.

  * Why: Previously, it was believed that there is no way that a nonempty
    ssh_node_state_write_access could be used constructively, but after
    consulting the Consensus team, we (the Governance team) learned that this is
    not true. In particular, it could be useful during a subnet recovery, even
    though this capability generally wouldn't be used during a "typical" subnet
    recovery.


# 2025-10-24: Proposal 139085

http://dashboard.internetcomputer.org/proposal/139085

## Added

* New set_subnet_operational_level method. This is only callable by
  Governance. Currently, Governance has no active code path (in release builds)
  that calls this method. However, once the SetSubnetOperationalLevel proposal
  type is enabled, this will effectively become an active feature. This will be
  used in a slightly improved subnet recovery procedure. Thus, this would only
  be used in rare extraordinary situations.

## Changed

* `ssh_node_state_write_access` can have at most 50 elements. Previously, there
  was no limit. (This brings this field in line with other ssh_*_access fields.)

# 2025-10-17: Proposal 138992

http://dashboard.internetcomputer.org/proposal/138992

## Changed

Swapping out a node, if the subnet is halted in the registry, is disabled.

# 2025-10-10: Proposal 138914

http://dashboard.internetcomputer.org/proposal/138914

## Added

- Added `registry_latest_version` as an exposed metric at http endpoint `/metrics`.

## Changed

- Added rate limiting to certain registry operations.

# 2025-10-03: Proposal 138825

http://dashboard.internetcomputer.org/proposal/138825

## Fixed

- The `migrate_canisters` endpoint recertifies registry.

# 2025-09-26: Proposal 138718

http://dashboard.internetcomputer.org/proposal/138718

## Added

- Whitelisted the migration canister to call `migrate_canisters`

# 2025-09-05: Proposal 138371

http://dashboard.internetcomputer.org/proposal/138371

## Added

* New update method that will be used for node swapping feature.
* `migrate_canisters` returns the new registry version.

# 2025-08-22: Proposal 138164

http://dashboard.internetcomputer.org/proposal/138164

## Removed

* The single entry routing table is no longer updated when there are changes to the routing table.

# 2025-08-15: Proposal 137917

http://dashboard.internetcomputer.org/proposal/137917

## Added

- Added AMD SEV launch measurements to ReplicaVersionRecord, replacing the previous
  `guest_launch_measurement_sha256_hex` field with a new `guest_launch_measurements` field that can contain multiple
  measurements with metadata.

## Removed

- Removed the `guest_launch_measurement_sha256_hex` field from ReplicaVersionRecord in favor of the
  `guest_launch_measurements` field.

# 2025-07-18: Proposal 137500

http://dashboard.internetcomputer.org/proposal/137500

Back fill some node records with reward type.

# 2025-07-11: Proposal 137347

http://dashboard.internetcomputer.org/proposal/137347

## Changed

* `create_subnet` now returns the new subnet's ID.

# 2025-07-06: Proposal 137254

http://dashboard.internetcomputer.org/proposal/137254

## Added

* There is now a `canister_cycles_cost_schedule` field in `CreateSubnetPayload`
  and `SubnetRecord`. This isn't used yet, but it will be in the not too distant
  future, for [subnet rental].

[subnet rental]: https://dashboard.internetcomputer.org/proposal/128820

# 2025-06-20: Proposal 137081

http://dashboard.internetcomputer.org/proposal/137081

### Changed

* The `check_routing_table_invariants` method now checks the new canister_ranges_
  and ensures they match the `routing_table` record. The old invariant check will be
  removed once `routing_table` is removed.

# 2025-06-13: Proposal 136988

http://dashboard.internetcomputer.org/proposal/136988

## Added

- The RoutingTable is now also broken up into `canister_ranges_*` records, instead of only in a single
  `routing_table` record. This will allow clients to migrate to the new format incrementally, as both will continue
  to be available until all known clients have migrated to the new format, at which point `routing_table` will be
  removed.

## Changed

* When performing "large" mutations (greater than approximately 1.3 MiB),
  chunking is used. This has no effect on how mutations are written. Rather,
  this affects how large mutations and records are read. For non-large
  mutations, this has no effect. Chunking means that to fetch a large mutation
  or record, clients must make follow up `get_chunk` canister method calls.
  Because of this requirement, this is a breaking change (for clients who read
  large mutations/records). This breaking change and how clients migrate was
  [announced at the end of March in a forum][chunking] (and various other
  channels). This release marks the end of the "migration window" described in
  the aforelinked forum post.

[chunking]: https://forum.dfinity.org/t/breaking-registry-changes-for-large-records/42893?u=daniel-wong

# 2025-06-06: Proposal 136894

http://dashboard.internetcomputer.org/proposal/136894

## Added

- `add_node_operator` and `update_node_operator_config` methods both support a new field `max_rewardable_nodes`,
  with the same structure as `rewardable_nodes`, but with a different purpose. This field will set the upper limit
  on the number of nodes that can be rewarded for a given node operator for the next version of Node Provider Rewards.

# 2025-05-16: Proposal 136695

http://dashboard.internetcomputer.org/proposal/136695

## Changed

* The field `node_reward_type` in AddNodePayload is now required to be populated with a valid node_reward_type when
  adding a node (in `do_add_node`) if a node_rewards table record is present in the registry.

# 2025-05-10: Proposal 136581

http://dashboard.internetcomputer.org/proposal/136581

## Added

* Added new endpoint for `migrate_canisters` which is only callable by governance, and updates the routing table for
  the provided canisters when called so that requests will be routed to a different subnet. This will be used to support
  the broader canister migrations feature.

* Started populating `timestamp_seconds` fields.

## Changed

* The `create_subnet` and `recover_subnet` calls are using the `reshare_chain_key` endpoint rather than the old
  `compute_initial_i_dkg_dealings` endpoint. With this change, recovery of vetkeys is supported.

# 2025-05-02: Proposal 136428

http://dashboard.internetcomputer.org/proposal/136428

No behavior changes. When there are large registry records, then, the new code
here will behave differently (per [this forum post]), but there is currently no
way to generate such records.

[this forum post]: https://forum.dfinity.org/t/breaking-registry-changes-for-large-records/42893

# 2025-04-25: Proposal 136371

http://dashboard.internetcomputer.org/proposal/136371

## Changed

* `get_node_providers_monthly_xdr_rewards` can now take an optional paramter to specify the Registry version to use when
  calculating the rewards.

# 2025-03-28: Proposal 136007

http://dashboard.internetcomputer.org/proposal/136007

This is a maintenance upgrade.

# 2025-03-21: Proposal 135934

http://dashboard.internetcomputer.org/proposal/135934

No "real" behavior changes. This is just a maintenance upgrade.

Technically, there is a new get_chunk method, but it does not actually do anything useful yet. Watch this space.

# 2025-02-13: Proposal 135300

http://dashboard.internetcomputer.org/proposal/135300

## Fixed

### Disable replacement of nodes that are active in subnets

Direct node replacements of nodes that are active in a subnet may result in unexpected behavior and potential problems
in the current Consensus code.
So to be on the safe side we need to disable the functionality on the Registry side until the rest of the core protocol
can handle it safely.

# 2025-02-07: Proposal 135207

http://dashboard.internetcomputer.org/proposal/135207

## Changed

### Migrate Registry to use ic_stable_structures' MemoryManager

This update migrates registry from using dfn_core to using virtual memory regions provided by ic_stable_structures
MemoryManager. This allows in the future to migrate the Registry records into stable memory.

### Automatically replace the nodes when an active API boundary node is replaced

`add_node` will now also automatically replace a node if it is being redeployed and has
been active as an API boundary node before. It will fail if the redeployed node does not
meet the requirements for an API boundary node (i.e., is configured with a domain name).

## Deprecated

The legacy ECDSA-specific fields are no longer supported in Registry canister's subnet operations
(creation, updating, recovery). Please use the more expressive chain key configuration keys:

* `ecdsa_config` → `chain_key_config`
* `ecdsa_key_signing_enable` → `chain_key_signing_enable`
* `ecdsa_key_signing_disable` → `chain_key_signing_disable`

## Fixed

### Backfill node_reward_type for existing nodes

A one-time migration to fill in the `node_reward_type` field for existing nodes was added. Previously, there was no
on-chain connection between the specific nodes and their reward types. This data came from off-chain sources
at DFINITY. In the future, the `node_reward_type` will be used to determine the reward type for each node, and
it will be a required field for node registration in the IC.

# 2025-01-20: Proposal 134904

http://dashboard.internetcomputer.org/proposal/134904

## Changed

### Support for node redeployment and replacement even if the node is in a subnet

During node redeployments support for replacing an existing node with the same
IP address even if the existing node is currently in a subnet.
The new node id will be added to the subnet and the old node id will be removed
from the subnet without any intervention being required from the users or the community.

Previously, an additional NNS proposal for removing and replacing the old node in
the subnet was required to enable redeployments for such nodes.
Such behavior is conservative and not strictly necessary since the subnet
decentralization is not affected when the new node has all properties
identical as the old node, which is the case if the IPv6 address is unchanged.

END
