#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/acceptance-remount-lib.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
transcript="$tmp/expect.log"

# Clean mount/unmount: test transcript capture and successful exit together.
printf '%s\n' 'Vault password:' 'QuantumVault unmounted and vault session locked.' >"$transcript"
acceptance_shutdown_check 0 "$transcript"
printf 'PASS: successful mount plus clean-unmount confirmation\n'

# Failed mount and unexpected process exit must never be accepted, even if a
# stale transcript happens to contain the success line.
if acceptance_shutdown_check 1 "$transcript"; then exit 1; fi
printf 'PASS: failed mount exit rejected\n'
if acceptance_shutdown_check 7 "$transcript"; then exit 1; fi
printf 'PASS: unexpected process exit rejected\n'

# A timed-out shutdown is represented by the bounded supervisor's timeout code.
if acceptance_shutdown_check 124 "$transcript"; then exit 1; fi
printf 'PASS: shutdown timeout rejected\n'

# Exit status zero alone is insufficient when the clean-shutdown confirmation
# was absent from the fully closed transcript.
: >"$transcript"
if acceptance_shutdown_check 0 "$transcript"; then exit 1; fi
printf 'PASS: missing shutdown confirmation rejected\n'

# Unreadable/missing Expect output must be reported as missing evidence.
if acceptance_shutdown_check 0 "$tmp/not-created.log"; then exit 1; fi
printf 'PASS: missing transcript rejected\n'

# The supervisor helper must return a child's real exit status and enforce its
# timeout instead of waiting indefinitely.
(exit 7) &
unexpected_pid=$!
if acceptance_wait_for_child "$unexpected_pid" 3; then exit 1; else child_status=$?; fi
[[ "$child_status" == 7 ]]
printf 'PASS: supervisor propagates unexpected child exit\n'

sleep 5 &
slow_pid=$!
if acceptance_wait_for_child "$slow_pid" 1; then exit 1; else child_status=$?; fi
[[ "$child_status" == 124 ]]
kill "$slow_pid" 2>/dev/null || true
wait "$slow_pid" 2>/dev/null || true
printf 'PASS: supervisor times out a stuck child\n'
