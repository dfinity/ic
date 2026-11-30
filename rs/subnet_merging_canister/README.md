# Subnet Merging Canister

This canister records the artifacts of subnet merges, after checking that they
are consistent, so that everyone can check the NNS proposal that recovers the
destination subnet of a merge against them.

A subnet merge halts the source subnet and the destination subnet at a CUP each,
merges the states they halted at into one state (the state of the destination
subnet, plus the canisters and canister snapshots of the source subnet), and
recovers the destination subnet at the merged state through an NNS proposal for
a recovery CUP. The source subnet is deleted afterwards.

## Configuration

The init and post-upgrade argument (`InitArgs`) sets

* `whitelist`: the principals allowed to upload and submit artifacts;
* `root_key`: the DER encoded root key that certificates are verified against,
  which defaults to the root key of the ICP mainnet.

## Recording a merge

A whitelisted principal stages the following artifacts (`Artifact`), each in
chunks through `append_chunk`, as messages are too small for whole manifests:

| Artifact | Encoding |
|---|---|
| `SourceCertificate`, `DestinationCertificate` | CBOR encoded certificate whose tree contains `/subnet/<subnet ID>/public_key`, e.g. of a `read_state` response for this path |
| `SourceCup`, `DestinationCup` | the CUP the subnet halted at, as a protobuf encoded `types.v1.CatchUpPackage` |
| `SourceManifest`, `DestinationManifest` | the manifest of the state the subnet halted at, as a protobuf encoded `state.sync.v1.Manifest` |
| `MergedCup` | the recovery CUP of the destination subnet, as a protobuf encoded `types.v1.CatchUpPackage` |
| `MergedManifest` | the manifest of the merged state, as a protobuf encoded `state.sync.v1.Manifest` |

`append_chunk` takes the offset of the chunk within the artifact, which has to
be the number of bytes of the artifact staged so far, so that a retried call
cannot append a chunk twice. `get_staged_sizes` returns the number of bytes
staged per artifact and `clear_staged` discards everything the caller staged.
Staged artifacts are kept on the heap and discarded by upgrades.

`submit_merge` then checks that the staged artifacts are those of the merge of
`source_subnet_id` into `destination_subnet_id`:

* the certificate of each subnet is signed with the root key, either directly
  (e.g. a certificate of the NNS subnet) or through a delegation from the NNS
  subnet to the subnet itself, and certifies the public key of the subnet;
* the CUP of each subnet is signed with the public key of the subnet;
* the root hash of the manifest of each subnet is the state hash of its CUP;
* the root hash of the merged manifest is the state hash of the merged CUP, and
  the merged manifest is the result of merging the manifests of the two subnets
  (see `ic_state_manifest::merge::merge_manifests`);
* the merged CUP is above the CUPs of both subnets, in height and in time.

If any check fails, `submit_merge` traps, recording nothing and keeping the
artifacts staged. Otherwise, it records the artifacts in stable memory, keyed by
the source subnet ID (which is unique, as the source subnet is deleted after the
merge), and discards them from the staging area.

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
calls, only the last step changes it, by recording the merge. Each step checks
that the caller did not change the staged artifacts since `submit_merge` was
called, and `submit_merge` traps if the caller did. The test
`records_mainnet_sized_merges_within_the_instruction_limit` checks that each
step of a merge of mainnet-sized states stays within the instruction limit of a
message, and that two such merges are recorded, across an upgrade.

## Checking a merge

The canister cannot check everything that makes a merge sound: whether the two
subnets halted at their CUPs and whether the merged CUP is the one the NNS
recovered the destination subnet from depend on the registry. Instead, the query
`get_merge`, which takes the ID of the source subnet, returns the parts of the
three CUPs of the merge that are needed to check this against the registry:
their subnet ID, height, time (`time_nanos`), state hash and registry version
(the registry version of the DKG summary of the CUP). The parts of the two
halting CUPs come from their signed contents. For the merged CUP, which is not
signed, the subnet ID is the destination subnet ID that `submit_merge` was given.

The checks below rely on what `get_merge` returns being what the canister
recorded, so `get_merge` has to be called in replicated mode, i.e. as an update
call (e.g. with `dfx canister call --update`), whose response the subnet
certifies. The response to an ordinary (non-replicated) query comes from a
single node, which could make it up.

Let `S`, `D` and `M` be the source, destination and merged CUP returned by
`get_merge`. Then check, in the registry:

1. *The two subnets halted at their CUPs.* The subnet record of the source subnet
   at version `S.registry_version` has `halt_at_cup_height` set, and so does the
   subnet record of the destination subnet at version `D.registry_version`.
   Consensus decides whether a subnet halts at a CUP from its subnet record at
   the registry version of the CUP, so such a subnet produces no block above the
   CUP, whatever later registry versions say. Only a recovery CUP, i.e. a change
   of its `catch_up_package_contents` record, can restart it.
2. *The destination subnet was recovered from the merged CUP, and from no other
   CUP after halting.* The `catch_up_package_contents` record of the destination
   subnet was changed at version `M.registry_version` (a registry CUP has the
   version of the change of its contents as its registry version), to the height,
   time and state hash of `M`, which are the ones of the NNS proposal that
   recovered the destination subnet. Before that, the record was last changed at
   or before version `D.registry_version`.
3. *The source subnet was not recovered after halting.* The
   `catch_up_package_contents` record of the source subnet was not changed after
   version `S.registry_version`, up to the version at which the canister ID
   ranges of the source subnet are routed to the destination subnet (after that,
   the source subnet hosts no canisters).

Together with what `submit_merge` checks, this shows that the destination subnet
was recovered from the merge of the last states of the two subnets.
