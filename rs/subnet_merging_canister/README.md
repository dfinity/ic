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

The canister looks up the public keys, subnet records and CUP contents of
subnets in the registry canister (`rwlgt-iiaaa-aaaaa-aaaaa-cai`), so it can run
on any subnet of an IC whose NNS hosts the registry canister under that ID, such
as the ICP mainnet.

## Recording a merge

A whitelisted principal stages the following artifacts (`Artifact`), each in
chunks through `append_chunk`, as messages are too small for whole manifests:

| Artifact | Encoding |
|---|---|
| `SourceCup`, `DestinationCup` | the CUP the subnet halted at, as a protobuf encoded `types.v1.CatchUpPackage` |
| `SourceManifest`, `DestinationManifest` | the manifest of the state the subnet halted at, as a protobuf encoded `state.sync.v1.Manifest` |
| `MergedManifest` | the manifest of the merged state, as a protobuf encoded `state.sync.v1.Manifest` |

`append_chunk` takes the offset of the chunk within the artifact, which has to
be the number of bytes of the artifact staged so far, so that a retried call
cannot append a chunk twice. `get_staged_sizes` returns the number of bytes
staged per artifact and `clear_staged` discards everything the caller staged.
Staged artifacts are kept on the heap and discarded by upgrades.

Once the NNS has recovered the destination subnet from the merged state and
deleted the source subnet, `submit_merge` takes the staged artifacts with
`source_subnet_id`, `destination_subnet_id`, `merged_registry_version` (the
registry version at which the `catch_up_package_contents` record of the
destination subnet was changed for its recovery) and
`source_deletion_registry_version` (the registry version at which the source
subnet was deleted). Let `S` and `D` be the CUPs the source and destination
subnets halted at, and `M` the CUP the destination subnet was recovered from.
`submit_merge` reads `M` from the `catch_up_package_contents` record of the
destination subnet at `merged_registry_version`, and checks:

1. *Each subnet halted at its CUP.* The CUP of each subnet is signed with the
   threshold signing public key that the registry holds for the subnet at the
   registry version of the CUP (the registry version of its DKG summary). This
   is the key the subnet signed the CUP with, and the registry keeps it at that
   version even after the source subnet is deleted, or after the destination
   subnet gets a new key when it is recovered. The subnet record of the subnet
   at that version has `halt_at_cup_height` set: consensus decides whether a
   subnet halts at a CUP from its subnet record at the registry version of the
   CUP, so the subnet produces no block above the CUP, whatever later registry
   versions say. Only a recovery, i.e. a change of its
   `catch_up_package_contents` record, can restart it.
2. *The destination subnet was recovered from `M`, and from no other CUP after
   halting.* Its `catch_up_package_contents` record was changed at
   `merged_registry_version`, above the registry version of `D`, for a recovery
   (which sets the height, time and state hash of `M` to the ones of the NNS
   proposal that recovered the subnet), and before that, last changed at or
   before the registry version of `D`.
3. *The source subnet was not recovered after halting.* Its
   `catch_up_package_contents` record, which only the deletion of the subnet
   deletes, was deleted at `source_deletion_registry_version`, above the
   registry version of `S`, and before that, last changed at or before the
   registry version of `S`. So the source subnet stayed halted until it was
   deleted.
4. *The merged state is the merge of the states the two subnets halted at.* The
   root hash of the manifest of each subnet is the state hash of its CUP, the
   root hash of the merged manifest is the state hash of `M`, and the merged
   manifest is the result of merging the manifests of the two subnets (see
   `ic_state_manifest::merge::merge_manifests`). `M` is above `S` and `D`, in
   height and in time.

The canister reads the registry through calls to the registry canister, whose
responses it can trust as they are part of the replicated execution of the
calls. As the registry versions are given, each check takes a fixed number of
`get_value` calls; `get_value` does not return the version at which a key was
deleted, so `source_deletion_registry_version` cannot be looked up instead.

If any check fails, `submit_merge` traps, recording nothing and keeping the
artifacts staged. Otherwise, it records the merge in stable memory, keyed by
the source subnet ID (which is unique, as the source subnet is deleted after the
merge), and discards the staged artifacts. A recorded merge consists of what
`get_merge` returns; the artifacts themselves are not kept.

To keep `submit_merge` cheap, `append_chunk` computes the root hash of each
manifest as it is staged, hashing each sub-manifest (1 MiB of its encoding) as
soon as it is complete. A manifest whose encoding hashes to the state hash of a
signed CUP is the one the subnet computed, so `submit_merge` does not check that
the manifests of the two subnets are internally consistent, nor does it decode
the merged manifest: it compares its encoding with the encoding of the result
of merging the manifests of the two subnets.

For mainnet-sized states, the checks still take more instructions than a single
message may. `submit_merge` therefore runs them in steps, calling the canister
itself (the hidden method `noop`) after each, so that each step runs in a
message of its own. As the state of the canister is persisted at each of these
calls, only the last step changes it, by recording the merge and discarding
the staged artifacts. Each step checks
that the caller did not change the staged artifacts since `submit_merge` was
called, and `submit_merge` traps if the caller did. The test
`records_mainnet_sized_merges_within_the_instruction_limit` checks that each
step of a merge of mainnet-sized states stays within the instruction limit of a
message, and that two such merges are recorded, across an upgrade.

## Looking up a merge

The query `get_merge`, which takes the ID of the source subnet, returns the CUPs
of the merge (`S`, `D` and `M`, with their subnet ID, height, time
(`time_nanos`), state hash and registry version, as checked by `submit_merge`)
and `source_deletion_registry_version`. The parts of `S` and `D` come from their
signed contents, and the parts of `M` from the `catch_up_package_contents` record
of the destination subnet at `M.registry_version`.

That `get_merge` returns a merge means that the merge passed the checks of
`submit_merge`, but only if the response is what the canister recorded, so
`get_merge` has to be called in replicated mode, i.e. as an update call (e.g.
with `dfx canister call --update`), whose response the subnet certifies. The
response to an ordinary (non-replicated) query comes from a single node, which
could make it up.
