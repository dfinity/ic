#!/usr/bin/env bash
set -Eeuo pipefail

NNS_TOOLS_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)
source "$NNS_TOOLS_DIR/lib/include.sh"

help() {
    print_green "
Usage: $0 <CANISTER_NAME> <TARGET_VERSION> (<CANDID_ARGS> <OUTPUT_FILE>)
  CANISTER_NAME: Canister name to be deployed (from rs/nns/canister_ids.json)
  TARGET_VERSION: Git hash of version to be deployed to production
  CANDID_ARGS: Candid string to encode as as initial arguments for the canister. Empty string to ignore
  OUTPUT_FILE: File to write contents to (otherwise stdout is used)

  Environment_variables:
   PREVIOUS_COMMIT: (optional) Git hash of last deployed version for cases when the canister's git version is not
    available in the metadata, or needs to be overridden.

  This script will output text for a proposal to upgrade a given canister.  That text should be modified by hand
  to include any additional information that should be in the proposal.
  "
    exit 1
}

if [ $# -lt 2 ]; then
    help
fi

CANISTER_NAME=$1
NEXT=$2
LAST=${PREVIOUS_COMMIT:-$(nns_canister_git_version ic "$CANISTER_NAME")}
CANDID_ARGS=${3:-}
OUTPUT_FILE=${4:-}

IC_ROOT=$(repo_root)

# Check that we actually have the new commit (i.e. the one that we want to
# upgrade to).
if ! git rev-parse --verify "${NEXT}^{commit}" >/dev/null 2>&1; then
    echo "We do not have the new commit (${NEXT}). Try \`git fetch origin\`? Aborting." >&2
    exit 1
fi

# Check that the previous commit (generally, the one currently in production) is
# an ancestor of the new one.
if ! git merge-base --is-ancestor "${LAST}" "${NEXT}" 2>/dev/null; then
    echo "The previous commit (${LAST}) is NOT an ancestor of the commit we are trying " >&2
    echo "to upgrade to (${NEXT}). Maybe, try setting PREVIOUS_COMMIT? Aborting." >&2
    exit 1
fi

# Require args in the case of cycles-minting.
if [ "$CANISTER_NAME" == "cycles-minting" -a -z "$CANDID_ARGS" ]; then
    echo "cycles-minting requires upgrade arguments. We recommend setting them to '()', i.e.:"
    echo "$0 $CANISTER_NAME $NEXT '()'"
    exit 1
fi

generate_nns_upgrade_proposal_text "$LAST" "$NEXT" "$CANISTER_NAME" "$CANDID_ARGS" "$OUTPUT_FILE"
