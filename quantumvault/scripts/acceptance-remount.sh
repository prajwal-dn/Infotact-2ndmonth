#!/usr/bin/env bash
# Linux FUSE acceptance: write 10 MiB, unmount, remount, and verify persistence.
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
source "$SCRIPT_DIR/acceptance-remount-lib.sh"
RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"
TMP_PARENT="${TMPDIR:-/tmp}"
STATE_ROOT="${XDG_STATE_HOME:-$HOME/.local/state}/quantumvault-acceptance"
LOG_ROOT="${QV_ACCEPTANCE_LOG_ROOT:-$STATE_ROOT/$RUN_ID}"
TEST_ROOT="${QV_ACCEPTANCE_TEST_ROOT:-$TMP_PARENT/quantumvault-acceptance.$RUN_ID}"
VAULT="$TEST_ROOT/vault"
MOUNT="$TEST_ROOT/mount"
LOG="$LOG_ROOT/acceptance.log"
LOCK_FILE="$TMP_PARENT/quantumvault-acceptance.lock"
STARTUP_TIMEOUT="${QV_ACCEPTANCE_STARTUP_TIMEOUT:-180}"
IO_TIMEOUT="${QV_ACCEPTANCE_IO_TIMEOUT:-1200}"
UNMOUNT_TIMEOUT="${QV_ACCEPTANCE_UNMOUNT_TIMEOUT:-60}"
EXIT_TIMEOUT="${QV_ACCEPTANCE_EXIT_TIMEOUT:-60}"
FILE_SIZE=$((10 * 1024 * 1024))
CHUNK_SIZE=4096
MOUNT_PID=""
MOUNT_OWNED=0
TEST_PASSED=0
FINALIZED=0

mkdir -m 700 -p -- "$LOG_ROOT"
touch -- "$LOG"
exec 3>>"$LOG"
exec > >(tee -a "$LOG") 2>&1
LOG_TEE_PID=$!

record() { printf '[%s] %s\n' "$(date --iso-8601=seconds)" "$*"; }
fail() { record "FAIL: $*"; return 0; }
is_mountpoint() { mountpoint -q -- "$MOUNT"; }

finish_log() {
    local code="$1" status="$2"
    (( FINALIZED == 0 )) || return 0
    FINALIZED=1
    record "FINAL_STATUS=$status FINAL_EXIT_CODE=$code"
    record "Acceptance process completed."
    exec 1>&- 2>&-
    wait "$LOG_TEE_PID" 2>/dev/null || true
}

wait_for_child() {
    local pid="$1" status
    if acceptance_wait_for_child "$pid" "$EXIT_TIMEOUT"; then return 0; else status=$?; fi
    if (( status == 124 )); then record "FAIL: supervisor PID $pid did not exit within ${EXIT_TIMEOUT}s"; fi
    return "$status"
}

cleanup() {
    local rc=$? cleanup_failed=0 urc wrc
    trap - EXIT INT TERM HUP ERR
    set +e
    # Only unmount the exact mountpoint created and observed by this process.
    # This cannot match or affect any older acceptance directory.
    # The test directory was freshly created and checked unmounted before the
    # mount child was spawned. If readiness timed out just as it mounted, this
    # exact mountpoint still belongs to this invocation.
    if [[ -n "$MOUNT_PID" ]] && (( MOUNT_OWNED == 0 )) && is_mountpoint; then MOUNT_OWNED=1; fi
    if (( MOUNT_OWNED == 1 )); then
        if is_mountpoint; then
            record "Cleanup: unmounting this run's mount only: $MOUNT"
            timeout --signal=TERM --kill-after=5s "${UNMOUNT_TIMEOUT}s" fusermount3 -u -- "$MOUNT" >>"$LOG_ROOT/cleanup-unmount.log" 2>&1
            urc=$?
            if (( urc != 0 )) || is_mountpoint; then
                record "FAIL: cleanup unmount failed (exit $urc); see cleanup-unmount.log"
                cleanup_failed=1
            fi
        fi
    fi
    if [[ -n "$MOUNT_PID" ]]; then
        wait_for_child "$MOUNT_PID" >>"$LOG_ROOT/cleanup-supervisor.log" 2>&1
        wrc=$?
        if (( wrc != 0 )); then
            record "FAIL: mount supervisor did not exit cleanly (exit $wrc); see cleanup-supervisor.log"
            kill -TERM "$MOUNT_PID" 2>/dev/null
            sleep 1
            kill -KILL "$MOUNT_PID" 2>/dev/null
            wait "$MOUNT_PID" 2>/dev/null
            if [[ -f "${CHILD_PID_FILE:-}" ]]; then
                local child_pid child_args
                child_pid="$(cat -- "$CHILD_PID_FILE" 2>/dev/null)"
                child_args="$(ps -o args= -p "$child_pid" 2>/dev/null)"
                if [[ "$child_pid" =~ ^[0-9]+$ && "$child_args" == *"$QV_MOUNT_BINARY"* && "$child_args" == *"$VAULT"* && "$child_args" == *"$MOUNT"* ]]; then
                    record "Cleanup: terminating the mount child spawned by this run (PID $child_pid)"
                    kill -TERM "$child_pid" 2>/dev/null
                    sleep 1
                    child_args="$(ps -o args= -p "$child_pid" 2>/dev/null)"
                    if [[ "$child_args" == *"$QV_MOUNT_BINARY"* && "$child_args" == *"$VAULT"* && "$child_args" == *"$MOUNT"* ]]; then kill -KILL "$child_pid" 2>/dev/null; fi
                fi
            fi
            cleanup_failed=1
        fi
    fi
    if (( TEST_PASSED == 1 && cleanup_failed == 0 && rc == 0 )); then
        if rm -rf -- "$TEST_ROOT"; then
            record "PASS: removed this run's temporary vault and mount directory"
        else
            record "FAIL: could not remove this run's temporary directory; preserving remaining data"
            cleanup_failed=1
            rc=1
        fi
    else
        if [[ -e "$TEST_ROOT" ]]; then record "Preserving acceptance data at $TEST_ROOT"; else record "No test vault or mount was created."; fi
        record "Preserving logs at $LOG_ROOT"
    fi
    if (( cleanup_failed != 0 )); then rc=1; fi
    if (( TEST_PASSED == 1 && rc == 0 )); then finish_log 0 PASS; else finish_log "${rc:-1}" FAIL; fi
    exit "${rc:-1}"
}

on_error() {
    local line="$1" command="$2" rc="$3"
    record "FAIL: command exited $rc at line $line: $command"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'on_error "$LINENO" "$BASH_COMMAND" "$?"' ERR

record "QuantumVault remount acceptance started (run $RUN_ID)"
record "Persistent log: $LOG"
record "Test directory: $TEST_ROOT"
record "Timeouts: startup=${STARTUP_TIMEOUT}s; I/O=${IO_TIMEOUT}s; unmount=${UNMOUNT_TIMEOUT}s; exit=${EXIT_TIMEOUT}s"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then fail "another acceptance run holds $LOCK_FILE"; exit 2; fi
record "PASS: exclusive acceptance lock acquired"

for cmd in cargo expect fusermount3 mountpoint findmnt sha256sum python3 timeout flock tee ps; do
    command -v "$cmd" >/dev/null 2>&1 || { fail "required command unavailable: $cmd"; exit 2; }
done
[[ -c /dev/fuse && -r /dev/fuse && -w /dev/fuse ]] || { fail "/dev/fuse is missing or inaccessible"; exit 2; }
record "PASS: required tools and accessible /dev/fuse found"

mkdir -m 700 -- "$TEST_ROOT"
mkdir -m 700 -- "$VAULT" "$MOUNT"
if mountpoint -q -- "$MOUNT"; then fail "fresh mountpoint is unexpectedly mounted: $MOUNT"; exit 2; fi
record "PASS: fresh unique vault and unmounted mountpoint created"

read -r -s -p 'Temporary acceptance vault password: ' ACCEPTANCE_PASSWORD
printf '\n'
[[ -n "$ACCEPTANCE_PASSWORD" ]] || { fail "empty test password is not accepted"; exit 2; }
export ACCEPTANCE_PASSWORD

EXPECT_FILE="$LOG_ROOT/mount-session.exp"
cat >"$EXPECT_FILE" <<'EXPECT_EOF'
#!/usr/bin/expect -f
set timeout 30
set mode $env(QV_EXPECT_MODE)
set binary $env(QV_MOUNT_BINARY)
set vault $env(QV_VAULT_DIR)
set mountpoint $env(QV_MOUNT_DIR)
set password $env(ACCEPTANCE_PASSWORD)
set pidfile $env(QV_CHILD_PID_FILE)
log_file -noappend $env(QV_EXPECT_LOG)
log_user 1
if {$mode eq "init"} {
    spawn -- $binary --init $vault
    set childpid [exp_pid -i $spawn_id]
    set pidout [open $pidfile w]
    puts $pidout $childpid
    close $pidout
    expect {
        -re {New vault password: ?$} { send -- "$password\r" }
        timeout { puts stderr "FAIL: initialization password prompt timed out"; exit 30 }
        eof { puts stderr "FAIL: initializer exited before password prompt"; exit 31 }
    }
    expect {
        -re {Confirm password: ?$} { send -- "$password\r" }
        timeout { puts stderr "FAIL: password confirmation prompt timed out"; exit 32 }
        eof { puts stderr "FAIL: initializer exited before confirmation"; exit 33 }
    }
    expect {
        eof {}
        timeout { puts stderr "FAIL: vault initialization did not finish"; exit 34 }
    }
    set result [wait]
    exit [lindex $result 3]
} elseif {$mode eq "mount"} {
    spawn -- $binary $vault $mountpoint
    set childpid [exp_pid -i $spawn_id]
    set pidout [open $pidfile w]
    puts $pidout $childpid
    close $pidout
    expect {
        -re {Vault password: ?$} { send -- "$password\r" }
        timeout { puts stderr "FAIL: mount password prompt timed out"; exit 40 }
        eof { puts stderr "FAIL: mount process exited before password prompt"; exit 41 }
    }
    # Startup/readiness and operation limits are enforced by the parent shell.
    # Keep supervising the mounted child without a short idle timeout.
    set timeout -1
    expect eof
    set result [wait]
    exit [lindex $result 3]
} else {
    puts stderr "FAIL: invalid Expect mode"
    exit 2
}
EXPECT_EOF
chmod 600 -- "$EXPECT_FILE"

export QV_MOUNT_BINARY="$PROJECT_ROOT/target/debug/quantumvault-mount"
export QV_VAULT_DIR="$VAULT" QV_MOUNT_DIR="$MOUNT"
export QV_EXPECT_LOG="$LOG_ROOT/initialize.expect.log"
export CHILD_PID_FILE="$LOG_ROOT/initialize-child.pid"
export QV_CHILD_PID_FILE="$CHILD_PID_FILE"
export QV_EXPECT_MODE=init
record "Initializing fresh temporary vault"
timeout --signal=TERM --kill-after=5s "${IO_TIMEOUT}s" expect -f "$EXPECT_FILE" 2>&1 | tee "$LOG_ROOT/initialize.log"
record "PASS: vault initialization completed"

record "Building quantumvault-mount"
timeout --signal=TERM --kill-after=5s "${IO_TIMEOUT}s" cargo build --manifest-path "$PROJECT_ROOT/Cargo.toml" --bin quantumvault-mount 2>&1 | tee "$LOG_ROOT/build.log"
[[ -x "$QV_MOUNT_BINARY" ]] || { fail "mount binary was not produced"; exit 1; }
record "PASS: mount binary built"

EXPECTED="$TEST_ROOT/expected-plaintext.bin"
python3 - "$EXPECTED" "$FILE_SIZE" <<'PY'
import os, sys
path, total = sys.argv[1], int(sys.argv[2])
with open(path, "wb") as out:
    left = total
    while left:
        data = os.urandom(min(4096, left))
        out.write(data)
        left -= len(data)
    out.flush()
    os.fsync(out.fileno())
PY
EXPECTED_SIZE="$(stat -c %s -- "$EXPECTED")"
EXPECTED_HASH="$(sha256sum -- "$EXPECTED" | awk '{print $1}')"
[[ "$EXPECTED_SIZE" == "$FILE_SIZE" ]] || { fail "input size $EXPECTED_SIZE != $FILE_SIZE"; exit 1; }
printf '%s\n' "$EXPECTED_SIZE" >"$LOG_ROOT/size-before.txt"
printf '%s\n' "$EXPECTED_HASH" >"$LOG_ROOT/hash-before.txt"
record "PASS: generated 10 MiB random input (size=$EXPECTED_SIZE sha256=$EXPECTED_HASH)"

export QV_EXPECT_MODE=mount
record "Starting first FUSE mount"
CHILD_PID_FILE="$LOG_ROOT/mount-first-child.pid"
export QV_CHILD_PID_FILE="$CHILD_PID_FILE"
QV_EXPECT_LOG="$LOG_ROOT/mount-first.expect.log"
export QV_EXPECT_LOG
expect -f "$EXPECT_FILE" >"$LOG_ROOT/mount-first.log" 2>&1 &
MOUNT_PID=$!
deadline=$((SECONDS + STARTUP_TIMEOUT))
while (( SECONDS < deadline )); do
    if is_mountpoint; then MOUNT_OWNED=1; break; fi
    if ! kill -0 "$MOUNT_PID" 2>/dev/null; then
        wait "$MOUNT_PID" || true; MOUNT_PID=""
        fail "first mount process exited before readiness; see mount-first.log"; exit 1
    fi
    sleep 0.2
done
if (( MOUNT_OWNED == 0 )); then fail "first mount readiness timed out after ${STARTUP_TIMEOUT}s"; exit 1; fi
record "PASS: first mount ready at $MOUNT"

MOUNTED_FILE="$MOUNT/nested/ten-megabyte.bin"
timeout --signal=TERM --kill-after=5s "${IO_TIMEOUT}s" python3 - "$EXPECTED" "$MOUNTED_FILE" "$CHUNK_SIZE" <<'PY'
import os, sys
source, target, chunk = sys.argv[1], sys.argv[2], int(sys.argv[3])
os.makedirs(os.path.dirname(target), exist_ok=True)
with open(source, "rb") as src, open(target, "wb", buffering=0) as dst:
    while True:
        data = src.read(chunk)
        if not data:
            break
        dst.write(data)
    os.fsync(dst.fileno())
PY
record "PASS: wrote and fsynced 10 MiB in ${CHUNK_SIZE}-byte writes"

FIRST_SIZE="$(timeout --signal=TERM --kill-after=5s "${IO_TIMEOUT}s" stat -c %s -- "$MOUNTED_FILE")"
FIRST_HASH="$(timeout --signal=TERM --kill-after=5s "${IO_TIMEOUT}s" sha256sum -- "$MOUNTED_FILE" | awk '{print $1}')"
[[ "$FIRST_SIZE" == "$FILE_SIZE" ]] || { fail "pre-unmount size mismatch: expected $FILE_SIZE, got $FIRST_SIZE"; exit 1; }
[[ "$FIRST_HASH" == "$EXPECTED_HASH" ]] || { fail "pre-unmount SHA-256 differs from input"; exit 1; }
record "PASS: pre-unmount size and SHA-256 match input"

record "Unmounting first mount"
timeout --signal=TERM --kill-after=5s "${UNMOUNT_TIMEOUT}s" fusermount3 -u -- "$MOUNT" 2>&1 | tee "$LOG_ROOT/unmount-first.log"
if is_mountpoint; then fail "first mountpoint remains mounted"; exit 1; fi
record "PASS: first mount detached"
if wait_for_child "$MOUNT_PID"; then mount_exit_status=0; else mount_exit_status=$?; fi
record "mount_exit_status=$mount_exit_status (first)"
if ! kill -0 "$MOUNT_PID" 2>/dev/null; then MOUNT_PID=""; fi
if acceptance_shutdown_check "$mount_exit_status" "$LOG_ROOT/mount-first.expect.log"; then
    record "PASS: first mount reported clean shutdown in captured Expect transcript"
else
    check_status=$?
    if (( check_status == 1 )); then fail "first mount process exited with status $mount_exit_status; see mount-first.log and mount-first.expect.log"
    else fail "first mount exited zero but clean-shutdown confirmation is absent from mount-first.expect.log; inspect both first-mount logs"; fi
    exit 1
fi
MOUNT_OWNED=0
record "PASS: first mount process exited"

record "Starting second mount of same vault"
CHILD_PID_FILE="$LOG_ROOT/mount-second-child.pid"
export QV_CHILD_PID_FILE="$CHILD_PID_FILE"
QV_EXPECT_LOG="$LOG_ROOT/mount-second.expect.log"
export QV_EXPECT_LOG
expect -f "$EXPECT_FILE" >"$LOG_ROOT/mount-second.log" 2>&1 &
MOUNT_PID=$!
deadline=$((SECONDS + STARTUP_TIMEOUT))
while (( SECONDS < deadline )); do
    if is_mountpoint; then MOUNT_OWNED=1; break; fi
    if ! kill -0 "$MOUNT_PID" 2>/dev/null; then
        wait "$MOUNT_PID" || true; MOUNT_PID=""
        fail "second mount process exited before readiness; see mount-second.log"; exit 1
    fi
    sleep 0.2
done
if (( MOUNT_OWNED == 0 )); then fail "second mount readiness timed out after ${STARTUP_TIMEOUT}s"; exit 1; fi
record "PASS: second mount ready"

[[ -f "$MOUNTED_FILE" ]] || { fail "remounted file is missing"; exit 1; }
AFTER_SIZE="$(timeout --signal=TERM --kill-after=5s "${IO_TIMEOUT}s" stat -c %s -- "$MOUNTED_FILE")"
printf '%s\n' "$AFTER_SIZE" >"$LOG_ROOT/size-after.txt"
record "Remount size check: expected=$FILE_SIZE actual=$AFTER_SIZE"
[[ "$AFTER_SIZE" == "$FILE_SIZE" ]] || { fail "post-remount size mismatch: expected $FILE_SIZE, got $AFTER_SIZE"; exit 1; }
record "PASS: remounted file size equals 10 MiB"
AFTER_HASH="$(timeout --signal=TERM --kill-after=5s "${IO_TIMEOUT}s" sha256sum -- "$MOUNTED_FILE" | awk '{print $1}')"
printf '%s\n' "$AFTER_HASH" >"$LOG_ROOT/hash-after.txt"
record "Remount SHA-256 check: expected=$EXPECTED_HASH actual=$AFTER_HASH"
[[ "$AFTER_HASH" == "$EXPECTED_HASH" ]] || { fail "post-remount SHA-256 mismatch"; exit 1; }
record "PASS: remounted file SHA-256 matches original"

record "Unmounting second mount"
timeout --signal=TERM --kill-after=5s "${UNMOUNT_TIMEOUT}s" fusermount3 -u -- "$MOUNT" 2>&1 | tee "$LOG_ROOT/unmount-second.log"
if is_mountpoint; then fail "second mountpoint remains mounted"; exit 1; fi
record "PASS: second mount detached"
if wait_for_child "$MOUNT_PID"; then mount_exit_status=0; else mount_exit_status=$?; fi
record "mount_exit_status=$mount_exit_status (second)"
if ! kill -0 "$MOUNT_PID" 2>/dev/null; then MOUNT_PID=""; fi
if acceptance_shutdown_check "$mount_exit_status" "$LOG_ROOT/mount-second.expect.log"; then
    record "PASS: second mount reported clean shutdown in captured Expect transcript"
else
    check_status=$?
    if (( check_status == 1 )); then fail "second mount process exited with status $mount_exit_status; see mount-second.log and mount-second.expect.log"
    else fail "second mount exited zero but clean-shutdown confirmation is absent from mount-second.expect.log; inspect both second-mount logs"; fi
    exit 1
fi
MOUNT_OWNED=0
record "PASS: second mount process exited"

unset ACCEPTANCE_PASSWORD
TEST_PASSED=1
record "PASS: 10 MiB remount persistence verified (size=$AFTER_SIZE sha256=$AFTER_HASH)"
record "All acceptance assertions passed"
exit 0
