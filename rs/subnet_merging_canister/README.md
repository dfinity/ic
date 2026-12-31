# Subnet Merging Canister

This canister records subnet merges, after checking their artifacts against
each other and against the registry, so that everyone can rely on the
destination subnet of a recorded merge having been recovered from the merge of
the last states of the two subnets.

A subnet merge halts the source subnet and the destination subnet at a CUP each,
merges the states they halted at into one state (the state of the destination
subnet, plus the canisters and canister snapshots of the source subnet), and
recovers the destination subnet at the merged state through an NNS proposal for
a recovery CUP. The source subnet is deleted afterwards.

## Configuration

The init and post-upgrade argument (`InitArgs`) sets `whitelist`, the principals
allowed to upload and submit artifacts.

The canister reads the following records of the source and destination
subnets from the registry canister (`rwlgt-iiaaa-aaaaa-aaaaa-cai`):

| Registry key | Holds |
|---|---|
| `crypto_threshold_signing_public_key_<subnet ID>` | the public key that signs the CUPs of the subnet |
| `subnet_record_<subnet ID>` | the subnet record, including `halt_at_cup_height` |
| `catch_up_package_contents_<subnet ID>` | the contents of the CUP the subnet was created or last recovered from |

To recover a subnet, the NNS writes the height, time and state hash of the
recovery CUP into the `catch_up_package_contents` record of the subnet. Of that
record, the canister reads only these and that it is for a recovery.

## Recording a merge

Whitelisted principals jointly stage the following artifacts (`Artifact`),
each in chunks through `append_chunk`, as ingress messages are too small for
whole manifests:

| Artifact | Encoding |
|---|---|
| `SourceCup`, `DestinationCup` | the CUP the subnet halted at, as a protobuf encoded `types.v1.CatchUpPackage` |
| `SourceManifest`, `DestinationManifest` | the manifest of the state the subnet halted at, as a protobuf encoded `state.sync.v1.Manifest` |

The manifest of the merged state is not staged: `submit_merge` computes it from
the manifests of the two subnets.

`append_chunk` takes the offset of the chunk within the artifact, which has to
be the number of bytes of the artifact staged so far, so that a retried call
cannot append a chunk twice. `get_staged_sizes` returns the number of bytes
staged per artifact and `clear_staged` discards all staged artifacts. Staged
artifacts are kept on the heap and discarded by upgrades of the canister.

The subnet merging tool (`rs/recovery/subnet_merging`) uploads the artifacts
that its `merge` command leaves in its recovery directory and submits the merge
with its `upload-artifact-and-submit-merge` command, which signs its calls with
a key in a PEM file or with an HSM. Once the source subnet is deleted, `merge`
also records `merged_registry_version` and `source_deletion_registry_version`
(see below) in its recovery directory (`submit_merge_registry_versions.json`),
which the merge is submitted with unless other ones are given. If `merge` ran
on a node, its `download-artifacts` command first downloads the artifacts and
these registry versions from the node over SSH, so that the artifacts can be
uploaded from a machine with the HSM.

Once the NNS has recovered the destination subnet from the merged state and
deleted the source subnet, a whitelisted principal calls `submit_merge`, which
takes the staged artifacts with `source_subnet_id`, `destination_subnet_id`, `merged_registry_version` (the
registry version at which the `catch_up_package_contents` registry record of the
destination subnet was changed for its recovery) and
`source_deletion_registry_version` (the registry version at which the source
subnet was deleted). Let `S` and `D` be the CUPs the source and destination
subnets halted at, and `M` the CUP the destination subnet was recovered from.
`submit_merge` reads `M` from the `catch_up_package_contents` registry record of
the destination subnet at `merged_registry_version`, and checks:

1. *Each subnet halted at its CUP.* The CUP of each subnet is signed with the
   threshold signing public key that the registry holds for the subnet at the
   registry version of the CUP (the registry version of its DKG summary). The
   subnet record of the subnet at that version has `halt_at_cup_height` set:
   consensus decides whether a subnet halts at a CUP from its subnet record at
   the registry version of the CUP. Only a recovery, i.e. a change of its
   `catch_up_package_contents` registry record, can restart it.
2. *The destination subnet was recovered from `M`, and from no other CUP after
   halting.* Its `catch_up_package_contents` registry record was changed at
   `merged_registry_version`, above the registry version of `D`, for a recovery
   (which sets the height, time and state hash of `M` to the ones of the NNS
   proposal that recovered the subnet), and before that, last changed before
   the registry version of `D`.
3. *The source subnet was not recovered after halting.* Its
   `catch_up_package_contents` registry record, which only the deletion of the
   subnet deletes, was deleted at `source_deletion_registry_version`, above the
   registry version of `S`, and before that, last changed before the registry
   version of `S`. So the source subnet stayed halted until it was
   deleted.
4. *The merged state is the merge of the states the two subnets halted at.* The
   root hash of the manifest of each subnet is the state hash of its CUP, and
   the root hash of the result of merging the manifests of the two subnets (see
   `ic_state_manifest::merge::merge_consistent_manifests`) is the state hash of
   `M`. `M` is above `S` and `D`, in height and in time.
5. *No ingress message to the source subnet can be executed again.* The time
   of `M` is more than 6 minutes after the time of `S`. The source subnet
   accepted no ingress message expiring later than 5 minutes and 30 seconds
   (`MAX_INGRESS_TTL` plus `PERMITTED_DRIFT_AT_VALIDATOR`) after that, and the
   blocks of the destination subnet following `M` are no older than `M`, so
   every ingress message the source subnet accepted (and possibly executed,
   which the merged state does not remember) has expired by the time the
   destination subnet, which hosts the canisters of the source subnet after
   the merge, could execute it.

If any check fails, `submit_merge` traps, recording nothing and keeping the
artifacts staged. Otherwise, it records the merge in stable memory, keyed by
the source subnet ID (which is unique, as the source subnet is deleted after the
merge), and discards the staged artifacts. A recorded merge consists of what
`get_merge` returns; the artifacts themselves are not kept.

To keep `submit_merge` cheap, `append_chunk` computes the root hash of each
manifest as it is staged, hashing each sub-manifest (1 MiB of its encoding) as
soon as it is complete. A manifest whose encoding hashes to the state hash of a
signed CUP is the one the subnet computed, so `submit_merge` does not check that
the manifests of the two subnets are internally consistent.

For large states, validation can exceed the instruction limit of a single
message. The registry checks span several messages. Before each manifest step,
`submit_merge` calls the canister itself (the hidden method `noop`) so that the
step runs in a fresh message. Each message persists the canister state, even if
a later step traps. Hence, only the last step changes it (apart from the lock
below), by recording the merge and discarding the staged artifacts. Until `submit_merge` completes,
it holds a lock that rejects `append_chunk`, `clear_staged` and other calls to
`submit_merge`, so that the staged artifacts do not change during the
validation. The test `records_mainnet_sized_merges_within_the_instruction_limit`
uses the cumulative instruction count of `submit_merge` to measure all five
steps, including its registry callbacks. It checks that each step stays within
the instruction limit of a message and records two mainnet-sized merges across
an upgrade of the canister.

## Looking up a merge

The query `get_merge`, which takes the ID of the source subnet, returns the
subnet ID, height, time (`time_nanos`), state hash and registry version of the
CUPs of the merge (`S`, `D` and `M`, as checked by `submit_merge`), but not the
CUPs themselves, and `source_deletion_registry_version`. The parts of `S` and
`D` come from their signed contents, and the parts of `M` from the
`catch_up_package_contents` registry record of the destination subnet at
`M.registry_version`.

That `get_merge` returns a merge means that the merge passed the checks of
`submit_merge`.
