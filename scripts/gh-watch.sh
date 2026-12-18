#!/usr/bin/env bash
# Watch one Actions run to the end.
# Print the final summary after a pass.
# Print the failed log after a failure.

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <run-id>" >&2
    exit 2
fi

run_id="$1"

if gh run watch "$run_id" --exit-status >/dev/null; then
    gh run view "$run_id"
else
    gh run view "$run_id" --log-failed
fi
