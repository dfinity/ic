#!/usr/bin/env bash
set -Eeuo pipefail

NNS_TOOLS_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)
source "$NNS_TOOLS_DIR/lib/include.sh"

help() {
    print_green "
Usage: $0 <COMMIT_ID>
    COMMIT_ID: The commit ID to compare to

    Prints unreleased canister git logs. This indicates which canisters should be
    released.

    If your system is missing some of the CLI tools that I need, you can install those via, e.g.,
    $ cargo install ic-wasm idl2json_cli ...

"
    exit 1
}

RELEASE_CANDIDATE_COMMIT_ID="${1:-GARBAGE}"

AUTO_COMMIT_ID=false
if [[ "${RELEASE_CANDIDATE_COMMIT_ID}" == 'GARBAGE' ]]; then
    RELEASE_CANDIDATE_COMMIT_ID=$(latest_commit_with_prebuilt_artifacts 2>/dev/null)
    AUTO_COMMIT_ID=true

    COMMIT_DESCRIPTION=$(git show -s --format="%h (%cd)" --date=relative "${RELEASE_CANDIDATE_COMMIT_ID}")
    echo
    print_yellow "⚠️  Using the latest commit with prebuilt artifacts: ${COMMIT_DESCRIPTION}"
fi

NETWORK=ic

# Returns the ID of the commit that is an ancestor of origin/master (including
# origin/master itself) that's ANALOGOUS to the passed commit ID.
#
# To be more precise, what we mean by "analogous" is that the commit makes the
# same changes (more precisely, has the same patch-id). Otherwise, it is not
# specified what else must be the same.
#
# (Of course, commits that are already in origin/master are analogous to
# themselves.)
#
# Explodes if the number of such commits != 1.
find_analogous_master_commit_id() {
    local ORIGINAL_COMMIT_ID="${1}"

    # Already in origin/master: nothing to translate.
    if git merge-base --is-ancestor "${ORIGINAL_COMMIT_ID}" origin/master 2>/dev/null; then
        echo "${ORIGINAL_COMMIT_ID}"
        return 0
    fi

    local TITLE
    local COMMITTER_TIMESTAMP
    TITLE=$(git log -1 --format=%s "${ORIGINAL_COMMIT_ID}")
    COMMITTER_TIMESTAMP=$(git log -1 --format=%ct "${ORIGINAL_COMMIT_ID}")

    # Filter master commits by committer timestamp. (We do this first, because
    # it is cheap.)
    local CANDIDATES
    CANDIDATES=$(
        git log origin/master \
            --since=@"${COMMITTER_TIMESTAMP}" \
            --until=@"${COMMITTER_TIMESTAMP}" \
            --format='%H'
    )

    # Filter by diff, the actual source code changes. (Must be the same as in
    # ORIGINAL_COMMIT_ID.) This is done by patch ID, a hash of a normalized diff.
    local PATCH_ID
    PATCH_ID=$(git show "${ORIGINAL_COMMIT_ID}" | git patch-id --stable | cut -d' ' -f1)
    local MATCHES=()
    local CANDIDATE
    for CANDIDATE in ${CANDIDATES}; do
        local CANDIDATE_PATCH_ID
        CANDIDATE_PATCH_ID=$(git show "${CANDIDATE}" | git patch-id --stable | cut -d' ' -f1)
        if [[ "${CANDIDATE_PATCH_ID}" == "${PATCH_ID}" ]]; then
            MATCHES+=("${CANDIDATE}")
        fi
    done

    # Explode if the number of matches is not exactly 1.
    if [[ "${#MATCHES[@]}" -ne 1 ]]; then
        echo "ERROR: ${#MATCHES[@]} matches on origin/master for the original commit:" >&2
        echo "    ${ORIGINAL_COMMIT_ID}" >&2
        echo "    ${TITLE}" >&2
        exit 1
    fi

    # Warn on stderr, because stdout is this function's return value.
    print_yellow "⚠️  Using ${MATCHES[0]} in place of ${ORIGINAL_COMMIT_ID} (same change: ${TITLE})" >&2

    echo "${MATCHES[0]}"
}

list_new_canister_commits() {
    CANISTER_NAME="${1}"
    # Notice plural. Multiple values are separated by space. Because bash.
    CODE_DIRECTORIES="${2}"
    LATEST_RELEASED_COMMIT_ID="${3}"

    RANGE="${LATEST_RELEASED_COMMIT_ID}..${RELEASE_CANDIDATE_COMMIT_ID}"
    NEW_COMMITS=$(
        git \
            --no-pager \
            log \
            --format="%C(auto) %h %s" \
            "${RANGE}" \
            -- \
            ${CODE_DIRECTORIES} # No quote here is necessary, because plural.
    )

    INTERESTING_COMMITS=$(
        grep -v -E ' [0-9a-z]{10,12} (chore|refactor|test|docs)\b' <<<"$NEW_COMMITS" \
            || true
    )

    COMMIT_COUNT=$(grep . <<<"$NEW_COMMITS" | wc -l || true)
    INTERESTING_COMMIT_COUNT=$(grep . <<<"$INTERESTING_COMMITS" | wc -l || true)

    # Compose heading for canister.
    HEADING=$(printf "%-14s" "${CANISTER_NAME}") # Add space padding on right of canister name.
    HEADING="${HEADING} ${COMMIT_COUNT} new commits"
    if [[ "${COMMIT_COUNT}" -gt 0 ]]; then
        if [[ "${INTERESTING_COMMIT_COUNT}" -eq 0 ]]; then
            INTERESTING=NONE
        else
            INTERESTING="${INTERESTING_COMMIT_COUNT}"
        fi
        HEADING="${HEADING}, ${INTERESTING} interesting"
    fi

    # Print heading.
    echo
    if [[ "${INTERESTING_COMMIT_COUNT}" -gt 0 || "${COMMIT_COUNT}" -ge 5 ]]; then
        print_green "${HEADING}"
    else
        print_light_gray "${HEADING}"
    fi

    while IFS= read -r COMMIT_MESSAGE; do
        if echo "$COMMIT_MESSAGE" | grep -v -E ' [0-9a-z]{10,12} (chore|refactor|test|docs)\b' >/dev/null; then
            print_green "${COMMIT_MESSAGE}"
        else
            print_light_gray "${COMMIT_MESSAGE}"
        fi
    done <<<"${NEW_COMMITS}"

}

# Begin main.

echo
print_purple NNS
print_purple =====

for CANISTER_NAME in "${NNS_CANISTERS[@]}"; do
    LATEST_RELEASED_COMMIT_ID=$(find_analogous_master_commit_id "$(nns_canister_git_version "${NETWORK}" "${CANISTER_NAME}" 2>/dev/null)")
    CODE_DIRECTORIES=$(get_nns_canister_code_location "${CANISTER_NAME}")

    list_new_canister_commits "${CANISTER_NAME}" "${CODE_DIRECTORIES}" "${LATEST_RELEASED_COMMIT_ID}"
done

echo
echo
print_purple SNS
print_purple =====

for CANISTER_NAME in "${SNS_CANISTERS[@]}"; do
    LATEST_RELEASED_COMMIT_ID=$(find_analogous_master_commit_id "$(sns_mainnet_git_commit_id "${CANISTER_NAME}")")
    CODE_DIRECTORIES=$(get_sns_canister_code_location "${CANISTER_NAME}")

    list_new_canister_commits "${CANISTER_NAME}" "${CODE_DIRECTORIES}" "${LATEST_RELEASED_COMMIT_ID}"
done

if [[ "${AUTO_COMMIT_ID}" == true ]]; then
    echo
    echo
    print_yellow "⚠️  Used the latest commit with prebuilt artifacts: ${RELEASE_CANDIDATE_COMMIT_ID}"
fi
