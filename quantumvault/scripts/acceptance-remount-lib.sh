#!/usr/bin/env bash

# Return 0 only when the child exited successfully and its completed Expect
# transcript contains the mount binary's exact clean-shutdown confirmation.
# Return 1 for a nonzero/timeout exit, and 2 for missing/unreadable evidence.
acceptance_shutdown_check() {
    local exit_status="$1" transcript="$2"
    [[ "$exit_status" == 0 ]] || return 1
    [[ -r "$transcript" ]] || return 2
    grep -Fq -- 'QuantumVault unmounted and vault session locked.' "$transcript" || return 2
    return 0
}

# Wait for a child to exit and reap it, returning its exact exit code. Return
# 124 when it remains active past the supplied deadline.
acceptance_wait_for_child() {
    local pid="$1" timeout_seconds="$2"
    local deadline=$((SECONDS + timeout_seconds)) state
    while (( SECONDS < deadline )); do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid"
            return $?
        fi
        state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ "$state" == Z* ]]; then
            wait "$pid"
            return $?
        fi
        sleep 0.2
    done
    return 124
}
