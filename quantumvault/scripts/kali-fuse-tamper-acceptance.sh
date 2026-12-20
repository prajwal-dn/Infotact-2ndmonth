#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
BIN="$ROOT/target/debug/quantumvault-mount"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)-$$"
EVIDENCE="$HOME/quantumvault-fuse-tamper-$STAMP"
VAULT="$EVIDENCE/vault"
MOUNT="$EVIDENCE/mount"
FIFO="$EVIDENCE/password.fifo"
LOG="$EVIDENCE/tamper-acceptance.log"
EXPECT="$EVIDENCE/prompt.exp"
mkdir -m 700 "$EVIDENCE" "$VAULT" "$MOUNT"
exec > >(tee -a "$LOG") 2>&1
PASS="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
OWNED=""
SUPERVISOR=""
record() { printf '%s %s\n' "$1" "$2"; }
fail() { record FAIL "$*"; exit 1; }
cleanup() {
    rc=$?; trap - EXIT INT TERM
    if [[ -n "$OWNED" ]] && mountpoint -q "$OWNED"; then timeout 10s fusermount3 -u "$OWNED" || true; fi
    if [[ -n "$SUPERVISOR" ]]; then
        for _ in $(seq 1 200); do kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
        if kill -0 "$SUPERVISOR" 2>/dev/null; then record FAIL "supervisor remains active; evidence preserved"; rc=1; fi
    fi
    rm -f "$FIFO"
    printf 'evidence_directory=%s\ncompletion_status=%s\nfinal_exit_code=%s\n' "$EVIDENCE" "$([[ $rc == 0 ]] && echo COMPLETE || echo INCOMPLETE)" "$rc"
    exit "$rc"
}
trap cleanup EXIT

cat >"$EXPECT" <<'EOF'
#!/usr/bin/expect -f
set timeout 45
log_user 1
log_file -noappend $env(QV_EXPECT_TRANSCRIPT)
set fifo [open $env(QV_PASSWORD_FIFO) r]
set mode [lindex $argv 0]
set command [lrange $argv 1 end]
spawn -noecho {*}$command
if {$mode eq "init"} {
    expect -exact "New vault password: "
    gets $fifo value; send -- "$value\r"; set value ""
    expect -exact "Confirm password: "
    gets $fifo value; send -- "$value\r"; set value ""
} else {
    expect -exact "Vault password: "
    gets $fifo value; send -- "$value\r"; set value ""
}
close $fifo
if {$mode eq "mount"} { set timeout -1 }
expect { eof {} timeout { exit 124 } }
set result [wait]
exit [lindex $result 3]
EOF
chmod 700 "$EXPECT"

prompted() {
    mode=$1; transcript=$2; shift 2
    rm -f "$FIFO"; mkfifo -m 600 "$FIFO"
    export QV_PASSWORD_FIFO="$FIFO" QV_EXPECT_TRANSCRIPT="$transcript"
    /usr/bin/expect "$EXPECT" "$mode" "$@" >"$transcript" 2>&1 & SUPERVISOR=$!
    exec 3>"$FIFO"
    if [[ "$mode" == init ]]; then printf '%s\n%s\n' "$PASS" "$PASS" >&3; else printf '%s\n' "$PASS" >&3; fi
    exec 3>&-
    unset QV_PASSWORD_FIFO QV_EXPECT_TRANSCRIPT
}
wait_done() {
    seconds=$1
    for ((n=0;n<seconds*10;n++)); do kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
    kill -0 "$SUPERVISOR" 2>/dev/null && return 124
    set +e; wait "$SUPERVISOR"; result=$?; set -e; SUPERVISOR=""
    return "$result"
}
clean_owned() {
    mp=$1; transcript=$2
    unmounted=0
    for attempt in $(seq 1 10); do
        if timeout 10s fusermount3 -u "$mp" >>"$LOG" 2>&1; then unmounted=1; break; fi
        if ! mountpoint -q "$mp"; then unmounted=1; break; fi
        record INFO "unmount attempt $attempt reported a transient failure; retrying only owned mount $mp"
        sleep .5
    done
    [[ $unmounted == 1 ]] || fail "bounded unmount retries failed for this run's mountpoint"
    for _ in $(seq 1 100); do mountpoint -q "$mp" || break; sleep .1; done
    mountpoint -q "$mp" && fail "mount remained after unmount"
    if wait_done 20; then status=0; else status=$?; fi
    [[ $status == 0 ]] || fail "mount process exit after unmount=$status"
    grep -Fq 'QuantumVault unmounted and vault session locked.' "$transcript" || fail "clean shutdown confirmation missing"
    OWNED=""
}

record INFO "evidence=$EVIDENCE"
[[ -x "$BIN" && -c /dev/fuse ]] || fail "mount binary or /dev/fuse unavailable"
prompted init "$EVIDENCE/init.expect.log" "$BIN" --init "$VAULT"
if wait_done 90; then status=0; else status=$?; fi
[[ $status == 0 ]] || fail "disposable vault initialization failed: $status"
grep -Fq 'Vault initialized.' "$EVIDENCE/init.expect.log" || fail "init confirmation missing"
record PASS "fresh disposable vault initialized"

prompted mount "$EVIDENCE/mount.expect.log" "$BIN" "$VAULT" "$MOUNT"
for _ in $(seq 1 300); do mountpoint -q "$MOUNT" && break; kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
mountpoint -q "$MOUNT" || fail "clean baseline mount did not become ready"
OWNED="$MOUNT"
before_records=$(find "$VAULT" -maxdepth 1 -type f -name '*.qvlt' -printf '%f\n' | sort)
printf 'tamper test marker %s\n' "$STAMP" > "$MOUNT/tamper-probe.txt"
chmod 640 "$MOUNT/tamper-probe.txt"
mkdir "$MOUNT/metadata-dir"
chmod 750 "$MOUNT/metadata-dir"
sync -f "$MOUNT/tamper-probe.txt"
after_records=$(find "$VAULT" -maxdepth 1 -type f -name '*.qvlt' -printf '%f\n' | sort)
probe_record=$(comm -13 <(printf '%s\n' "$before_records") <(printf '%s\n' "$after_records") | head -n1)
[[ -n "$probe_record" ]] || fail "could not identify the marker's encrypted record"
base=${probe_record%.qvlt}
record PASS "baseline marker stored through FUSE"
clean_owned "$MOUNT" "$EVIDENCE/mount.expect.log"

PERSIST_MOUNT="$EVIDENCE/persistence-mount"
mkdir "$PERSIST_MOUNT"
prompted mount "$EVIDENCE/persistence.expect.log" "$BIN" "$VAULT" "$PERSIST_MOUNT"
for _ in $(seq 1 300); do mountpoint -q "$PERSIST_MOUNT" && break; kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
mountpoint -q "$PERSIST_MOUNT" || fail "persistence metadata mount did not become ready"
OWNED="$PERSIST_MOUNT"
[[ "$(cat "$PERSIST_MOUNT/tamper-probe.txt")" == "tamper test marker $STAMP" ]] || fail "marker contents did not persist"
[[ "$(stat -c '%a' "$PERSIST_MOUNT/tamper-probe.txt")" == 644 ]] || fail "regular-file mode did not return to the documented 644 remount default"
[[ "$(stat -c '%a' "$PERSIST_MOUNT/metadata-dir")" == 750 ]] || fail "directory mode did not persist across remount"
clean_owned "$PERSIST_MOUNT" "$EVIDENCE/persistence.expect.log"
record PASS "remount restored file content; directory mode 750 persisted; file mode reset 640 to documented default 644"
SIG_VAULT="$EVIDENCE/signature-tampered-vault"; SIG_MOUNT="$EVIDENCE/signature-tampered-mount"
mkdir "$SIG_VAULT" "$SIG_MOUNT"; cp -a "$VAULT/." "$SIG_VAULT/"
python3 - "$SIG_VAULT/$base.qvsg" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); b=bytearray(p.read_bytes()); b[-1]^=1; p.write_bytes(b)
PY
prompted mount "$EVIDENCE/signature-tamper.expect.log" "$BIN" "$SIG_VAULT" "$SIG_MOUNT"
for _ in $(seq 1 600); do
    mountpoint -q "$SIG_MOUNT" && break
    kill -0 "$SUPERVISOR" 2>/dev/null || break
    sleep .1
done
if mountpoint -q "$SIG_MOUNT"; then
    OWNED="$SIG_MOUNT"
    set +e; cat "$SIG_MOUNT/tamper-probe.txt" >"$EVIDENCE/signature-read.out" 2>"$EVIDENCE/signature-read.err"; read_status=$?; set -e
    [[ $read_status != 0 && ! -s "$EVIDENCE/signature-read.out" ]] || fail "tampered signature returned plaintext or read success"
    clean_owned "$SIG_MOUNT" "$EVIDENCE/signature-tamper.expect.log"
    record PASS "ML-DSA signature tampering rejected by FUSE read before returning bytes"
else
    if wait_done 20; then sig_status=0; else sig_status=$?; fi
    [[ $sig_status != 0 ]] || fail "tampered signature startup unexpectedly exited successfully"
    ! mountpoint -q "$SIG_MOUNT" || fail "mount unexpectedly remains active after signature rejection"
    grep -Fq 'ML-DSA-65 signature verification failed' "$EVIDENCE/signature-tamper.expect.log" || fail "signature tamper was rejected without the expected verification error"
    record PASS "ML-DSA signature tampering rejected during unlock: verification failed before mount; no plaintext path was exposed"
fi

DEK_VAULT="$EVIDENCE/dek-tampered-vault"; DEK_MOUNT="$EVIDENCE/dek-tampered-mount"
mkdir "$DEK_VAULT" "$DEK_MOUNT"; cp -a "$VAULT/." "$DEK_VAULT/"
python3 - "$DEK_VAULT/$base.qvdk" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); b=bytearray(p.read_bytes()); b[-1]^=1; p.write_bytes(b)
PY
prompted mount "$EVIDENCE/dek-tamper.expect.log" "$BIN" "$DEK_VAULT" "$DEK_MOUNT"
for _ in $(seq 1 300); do mountpoint -q "$DEK_MOUNT" && break; kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
if mountpoint -q "$DEK_MOUNT"; then
    OWNED="$DEK_MOUNT"
    set +e; cat "$DEK_MOUNT/tamper-probe.txt" >"$EVIDENCE/dek-read.out" 2>"$EVIDENCE/dek-read.err"; dek_status=$?; set -e
    [[ $dek_status != 0 && ! -s "$EVIDENCE/dek-read.out" ]] || fail "tampered AES-GCM-wrapped DEK returned plaintext or read success"
    clean_owned "$DEK_MOUNT" "$EVIDENCE/dek-tamper.expect.log"
    record PASS "AES-256-GCM wrapped-DEK authentication failed on FUSE read; no plaintext returned"
else
    if wait_done 20; then dek_mount_status=0; else dek_mount_status=$?; fi
    [[ $dek_mount_status != 0 ]] || fail "DEK-tampered startup unexpectedly exited successfully"
    ! mountpoint -q "$DEK_MOUNT" || fail "mount unexpectedly remains active after DEK authentication rejection"
    grep -Fq 'DEK authentication failed' "$EVIDENCE/dek-tamper.expect.log" || fail "DEK tamper was rejected without the expected AES-GCM authentication error"
    record PASS "AES-256-GCM wrapped-DEK authentication rejected the tampered record during startup; no mount or plaintext access was allowed"
fi
record PASS "ALL ISOLATED TAMPER CHECKS PASSED"
