#!/usr/bin/env bash
set -Eeuo pipefail

NNS_TOOLS_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)
source "$NNS_TOOLS_DIR/lib/include.sh"

help() {
    print_green "
Usage: $0 <SNS_CANISTER_TYPE> <TARGET_VERSION> (<OUTPUT_FILE>)
  SNS_CANISTER_TYPE: Canister type to be published (root, governance, ledger, swap, archive, index)
  TARGET_VERSION: Git hash of new version to be published to production
  OUTPUT_FILE: File to write contents to (otherwise stdout is used)

  Environment Variables:
   LAST_PUBLISHED_VERSION: (optional) Git hash of last version published to
    production. If not provided, the script will attempt to read the last
    published version from the metadata of the canister.

  This script will output text for publishing the WASM to SNS-W for a given SNS
  canister. That text should be modified by hand to include any additional
  information that should be in the proposal.
  "
    exit 1
}

if [ $# -lt 2 ]; then
    help
fi

SNS_CANISTER_TYPE=$1
TARGET_VERSION=$2
OUTPUT_FILE=${3:-}
LAST_PUBLISHED_VERSION=${LAST_PUBLISHED_VERSION:-$(sns_mainnet_git_commit_id "$SNS_CANISTER_TYPE")}

IC_ROOT=$(repo_root)

# Check that we actually have the new commit (i.e. the one that we want to
# publish).
if ! git rev-parse --verify "${TARGET_VERSION}^{commit}" >/dev/null 2>&1; then
    echo "We do not have the new commit (${TARGET_VERSION}). Try \`git fetch origin\`? Aborting." >&2
    exit 1
fi

# Check that the previous commit (generally, the latest one in SNS-WASM) for the
# same canister is an ancestor of the new one.
if ! git merge-base --is-ancestor "${LAST_PUBLISHED_VERSION}" "${TARGET_VERSION}" 2>/dev/null; then
    echo "The previous commit (${LAST_PUBLISHED_VERSION}) is NOT an ancestor of the commit we are trying " >&2
    echo "to publish (${TARGET_VERSION}). Maybe, try setting LAST_PUBLISHED_VERSION? Aborting." >&2
    exit 1
fi

generate_sns_bless_wasm_proposal_text "$LAST_PUBLISHED_VERSION" "$TARGET_VERSION" "$SNS_CANISTER_TYPE" "$OUTPUT_FILE"
