#!/usr/bin/env bash
#
# Prints the bash completion of bazel, for container-run.sh to source, if it is the one pinned below.
#
# Bazelisk downloads the completion (in Bazel's installer) without the hash check of
# ci/scripts/bazelisk/bazel. So it is only printed if it is the bazel-complete.bash in
# bazel-<.bazelversion>-installer-linux-x86_64.sh, whose signature is checked like those of the
# binaries pinned in ci/scripts/bazelisk/bazel. Otherwise this prints a warning to stderr only.

set -euo pipefail

completion_sha256=ff165c80702fe8c9ff7c99a143412b731051303b9aa4d388c377cbf5a1d5499e

completion="$(mktemp)"
trap 'rm -f "$completion"' EXIT

if ! bazel completion bash >"$completion"; then
    echo "$0: not loading the bash completion of bazel: bazel completion bash failed" >&2
elif ! echo "$completion_sha256  $completion" | sha256sum --check --status; then
    echo "$0: not loading the bash completion of bazel: it is not the one pinned in $0" >&2
else
    cat "$completion"
fi
