#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# End-to-end FUSE acceptance runner. Run only on the dedicated Kali VM.
# Creates and preserves its own vault, mountpoint, and logs under $HOME.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
BIN="$ROOT/target/debug/quantumvault-mount"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)-$$"
EVIDENCE="$HOME/quantumvault-fuse-acceptance-$STAMP"
VAULT="$EVIDENCE/vault"
MOUNT="$EVIDENCE/mount"
LOG="$EVIDENCE/acceptance.log"
FIFO="$EVIDENCE/password.fifo"
EXPECT="$EVIDENCE/prompt.exp"
mkdir -m 700 "$EVIDENCE" "$VAULT" "$MOUNT"
exec > >(tee -a "$LOG") 2>&1

OWNED=0
SUPERVISOR=""
PASS="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
MARKER="QV_ACCEPTANCE_MARKER_${STAMP}_$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"

record() { printf '%s %s\n' "$1" "$2"; }
fail() { record FAIL "$*"; exit 1; }

cleanup() {
    rc=$?
    trap - EXIT INT TERM
    if [[ "$OWNED" == 1 ]] && mountpoint -q "$MOUNT"; then
        record INFO "attempting bounded cleanup of this run's mount only: $MOUNT"
        timeout 10s fusermount3 -u "$MOUNT" >>"$LOG" 2>&1 || true
    fi
    if [[ -n "$SUPERVISOR" ]] && kill -0 "$SUPERVISOR" 2>/dev/null; then
        for _ in $(seq 1 100); do
            kill -0 "$SUPERVISOR" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$SUPERVISOR" 2>/dev/null; then
            record FAIL "owned mount supervisor did not exit; left process and evidence intact"
            rc=1
        fi
    fi
    rm -f "$FIFO"
    printf 'completion_status=%s\nfinal_exit_code=%s\n' "$([[ $rc == 0 ]] && echo COMPLETE || echo INCOMPLETE)" "$rc"
    exit "$rc"
}
trap cleanup EXIT

record INFO "evidence=$EVIDENCE"
record INFO "vault=$VAULT"
record INFO "mountpoint=$MOUNT"
record INFO "kernel=$(uname -sr)"
record INFO "rust=$(rustc --version)"
record INFO "liboqs=$(pkg-config --modversion liboqs)"
record INFO "fuse3=$(pkg-config --modversion fuse3)"
[[ -c /dev/fuse ]] || fail "/dev/fuse unavailable"
[[ -x /usr/bin/expect ]] || fail "Expect is required for non-logging password prompts"
if findmnt -rn -M "$MOUNT" >/dev/null 2>&1; then fail "unique mountpoint unexpectedly already mounted"; fi

cat >"$EXPECT" <<'EOF'
#!/usr/bin/expect -f
set timeout 40
log_user 1
log_file -noappend $env(QV_EXPECT_TRANSCRIPT)
if {[lindex $argv 0] ne "wrong"} {
    set fifo [open $env(QV_PASSWORD_FIFO) r]
}
proc secret {fifo} {
    if {[gets $fifo value] < 0} { error "password FIFO closed before password was available" }
    return $value
}
set mode [lindex $argv 0]
set command [lrange $argv 1 end]
spawn -noecho {*}$command
if {$mode eq "init"} {
    expect -exact "New vault password: "
    set value [secret $fifo]
    send -- "$value\r"
    set value ""
    expect -exact "Confirm password: "
    set value [secret $fifo]
    send -- "$value\r"
    set value ""
} elseif {$mode eq "wrong"} {
    expect -exact "Vault password: "
    send -- "wrong-password-for-acceptance\r"
} else {
    expect -exact "Vault password: "
    set value [secret $fifo]
    send -- "$value\r"
    set value ""
}
if {$mode ne "wrong"} { close $fifo }
if {$mode eq "mount"} { set timeout -1 }
expect {
    eof {}
    timeout { puts stderr "timed out waiting for child process"; exit 124 }
}
set result [wait]
exit [lindex $result 3]
EOF
chmod 700 "$EXPECT"

run_prompted() {
    mode=$1; transcript=$2
    shift 2
    rm -f "$FIFO"
    export QV_EXPECT_TRANSCRIPT="$transcript"
    if [[ "$mode" != wrong ]]; then
        mkfifo -m 600 "$FIFO"
        export QV_PASSWORD_FIFO="$FIFO"
    fi
    /usr/bin/expect "$EXPECT" "$mode" "$@" >"$transcript" 2>&1 &
    SUPERVISOR=$!
    if [[ "$mode" != wrong ]]; then
        # Expect opens the FIFO only after the actual password prompt appears.
        exec 3>"$FIFO"
        if [[ "$mode" == init ]]; then printf '%s\n%s\n' "$PASS" "$PASS" >&3; else printf '%s\n' "$PASS" >&3; fi
        exec 3>&-
    fi
    unset QV_PASSWORD_FIFO QV_EXPECT_TRANSCRIPT
}

wait_supervisor() {
    limit=$1
    for ((i=0; i<limit*10; i++)); do
        if ! kill -0 "$SUPERVISOR" 2>/dev/null; then
            set +e; wait "$SUPERVISOR"; status=$?; set -e
            SUPERVISOR=""
            return "$status"
        fi
        sleep 0.1
    done
    return 124
}

clean_shutdown() {
    label=$1
    transcript=$2
    record INFO "$label: requesting unmount of owned mountpoint"
    unmounted=0
    for attempt in $(seq 1 10); do
        if timeout 10s fusermount3 -u "$MOUNT" >>"$LOG" 2>&1; then
            unmounted=1
            break
        fi
        if ! mountpoint -q "$MOUNT"; then
            unmounted=1
            break
        fi
        record INFO "$label unmount attempt $attempt failed; retrying only this run's mount"
        sleep 0.5
    done
    [[ $unmounted == 1 ]] || fail "$label bounded unmount retries failed"
    for _ in $(seq 1 100); do
        mountpoint -q "$MOUNT" || break
        sleep 0.1
    done
    mountpoint -q "$MOUNT" && fail "$label mount remained mounted after unmount request"
    if wait_supervisor 20; then status=0; else status=$?; fi
    record INFO "$label mount supervisor exit=$status"
    [[ $status == 0 ]] || fail "$label mount process failed or timed out after unmount"
    grep -Fq 'QuantumVault unmounted and vault session locked.' "$transcript" || fail "$label clean-shutdown confirmation missing from completed Expect transcript"
    OWNED=0
    record PASS "$label clean unmount; process exited 0 and shutdown confirmation captured"
}

record INFO "building production FUSE mount binary"
timeout 600s cargo build --manifest-path "$ROOT/Cargo.toml" --bin quantumvault-mount || fail "production mount binary build failed"
[[ -x "$BIN" ]] || fail "production mount binary missing after successful build: $BIN"

record INFO "initializing fresh disposable vault through production --init flow"
run_prompted init "$EVIDENCE/init.expect.log" "$BIN" --init "$VAULT"
if wait_supervisor 60; then init_status=0; else init_status=$?; fi
SUPERVISOR=""
[[ $init_status == 0 ]] || fail "vault init exited $init_status"
grep -Fq 'Vault initialized.' "$EVIDENCE/init.expect.log" || fail "vault init confirmation absent"
record PASS "fresh vault initialized"

record INFO "checking protected PQC key records and restrictive permissions"
for f in mlkem_state.qvkm mlkem_private_key.qvpk mldsa_public.qvdp mldsa_private_key.qvpk; do
    [[ -s "$VAULT/$f" ]] || fail "expected PQC record absent: $f"
done
for f in mlkem_private_key.qvpk mldsa_private_key.qvpk; do
    mode=$(stat -c '%a' "$VAULT/$f")
    [[ "$mode" == 600 ]] || fail "$f mode is $mode, expected 600"
done
record PASS "ML-KEM-768 and ML-DSA-65 vault records present; private-key records mode 600"

start_mount() {
    transcript=$1
    run_prompted mount "$transcript" "$BIN" "$VAULT" "$MOUNT"
    pidfile="$EVIDENCE/child.pid"
    for _ in $(seq 1 600); do
        if mountpoint -q "$MOUNT"; then OWNED=1; return 0; fi
        if ! kill -0 "$SUPERVISOR" 2>/dev/null; then break; fi
        sleep 0.1
    done
    cat "$transcript" >>"$LOG"
    return 1
}

record INFO "starting first production FUSE mount"
start_mount "$EVIDENCE/mount-first.expect.log" || fail "first mount did not become ready"
findmnt -rn -M "$MOUNT" -o TARGET,FSTYPE,OPTIONS | sed 's/^/mount: /'
record PASS "first FUSE mount ready"

record INFO "testing root, directory, create/read, rename, append, truncate, delete, and permissions"
[[ -d "$MOUNT" ]] || fail "mounted root inaccessible"
mkdir -p "$MOUNT/nested/inner"
printf 'first line\n' > "$MOUNT/nested/inner/ops.txt"
[[ "$(cat "$MOUNT/nested/inner/ops.txt")" == 'first line' ]] || fail "initial read mismatch"
mv "$MOUNT/nested/inner/ops.txt" "$MOUNT/nested/inner/renamed.txt"
printf 'append line\n' >> "$MOUNT/nested/inner/renamed.txt"
[[ "$(cat "$MOUNT/nested/inner/renamed.txt")" == $'first line\nappend line' ]] || fail "append/read mismatch"
truncate -s 4 "$MOUNT/nested/inner/renamed.txt"
[[ "$(cat "$MOUNT/nested/inner/renamed.txt")" == 'firs' ]] || fail "truncate/read mismatch"
chmod 640 "$MOUNT/nested/inner/renamed.txt"
chmod 750 "$MOUNT/nested/inner"
[[ "$(stat -c '%a' "$MOUNT/nested/inner/renamed.txt")" == 640 ]] || fail "file permissions mismatch"
[[ "$(stat -c '%a' "$MOUNT/nested/inner")" == 750 ]] || fail "directory permissions mismatch"
printf 'delete me\n' > "$MOUNT/delete-me.txt"
rm "$MOUNT/delete-me.txt"
[[ ! -e "$MOUNT/delete-me.txt" ]] || fail "delete operation failed"
record PASS "root access and filesystem operations; file mode 640, directory mode 750"

record INFO "writing unique encrypted-record marker"
before_records=$(find "$VAULT" -maxdepth 1 -type f -name '*.qvlt' -printf '%f\n' | sort)
printf '%s\n' "$MARKER" > "$MOUNT/tamper-probe.txt"
sync -f "$MOUNT/tamper-probe.txt"
after_records=$(find "$VAULT" -maxdepth 1 -type f -name '*.qvlt' -printf '%f\n' | sort)
probe_record=$(comm -13 <(printf '%s\n' "$before_records") <(printf '%s\n' "$after_records") | head -n1)
[[ -n "$probe_record" ]] || fail "could not identify new encrypted marker record"
PROBE_BASE=${probe_record%.qvlt}
for ext in qvlt qvdk qvnc qvsg; do [[ -s "$VAULT/$PROBE_BASE.$ext" ]] || fail "missing marker record component .$ext"; done
if grep -aR -F -q -- "$MARKER" "$VAULT"; then fail "plaintext marker found in backing store"; fi
record PASS "marker persists only via encrypted records; qvlt/qvdk/qvnc/qvsg components present"

record INFO "creating and reading 10 MiB FUSE file"
LARGE="$MOUNT/large-10MiB.bin"
export QV_LARGE="$LARGE"
large_start=$(date +%s%N)
original_hash=$(python3 - <<'PY'
import hashlib, os
p=os.environ['QV_LARGE']
h=hashlib.sha256()
with open(p, 'wb', buffering=0) as f:
    remaining=10*1024*1024
    while remaining:
        block=os.urandom(min(1024*1024, remaining))
        f.write(block); h.update(block); remaining-=len(block)
    os.fsync(f.fileno())
print(h.hexdigest())
PY
)
unset QV_LARGE
large_size=$(stat -c '%s' "$LARGE")
read_hash=$(sha256sum "$LARGE" | cut -d' ' -f1)
large_end=$(date +%s%N)
elapsed_ms=$(((large_end-large_start)/1000000))
[[ "$large_size" == 10485760 ]] || fail "large file size $large_size != 10485760"
[[ "$read_hash" == "$original_hash" ]] || fail "large file readback SHA-256 mismatch"
record PASS "10MiB write/read size=$large_size sha256=$read_hash elapsed_ms=$elapsed_ms"

record INFO "recording pre-shutdown nonce allocator hashes"
nonce_hash_before=$(find "$VAULT" -maxdepth 1 -type f -name '*.qvnc' -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
clean_shutdown first "$EVIDENCE/mount-first.expect.log"

record INFO "remounting same vault for persistence checks"
start_mount "$EVIDENCE/mount-second.expect.log" || fail "second mount did not become ready"
[[ -d "$MOUNT/nested/inner" ]] || fail "nested directory missing after remount"
[[ "$(cat "$MOUNT/nested/inner/renamed.txt")" == 'firs' ]] || fail "renamed/truncated file content not persistent"
[[ "$(cat "$MOUNT/tamper-probe.txt")" == "$MARKER" ]] || fail "marker content not persistent"
[[ -f "$MOUNT/delete-me.txt" ]] && fail "deleted file reappeared after remount"
[[ "$(stat -c '%a' "$MOUNT/nested/inner")" == 750 ]] || fail "directory permissions not persistent"
remount_size=$(stat -c '%s' "$LARGE")
remount_hash=$(sha256sum "$LARGE" | cut -d' ' -f1)
[[ "$remount_size" == 10485760 ]] || fail "remount file size $remount_size != 10485760"
[[ "$remount_hash" == "$original_hash" ]] || fail "remount SHA-256 mismatch"
record PASS "remount persistence; 10MiB size=$remount_size sha256=$remount_hash"
nonce_hash_after=$(find "$VAULT" -maxdepth 1 -type f -name '*.qvnc' -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
[[ "$nonce_hash_after" == "$nonce_hash_before" ]] || fail "nonce allocator records changed during read-only remount verification"
record PASS "nonce allocator records remained stable during read-only verification"
nonce_hash_before_write=$nonce_hash_after
printf 'persisted nonce allocation check\n' >> "$MOUNT/tamper-probe.txt"
sync -f "$MOUNT/tamper-probe.txt"
nonce_hash_after_write=$(find "$VAULT" -maxdepth 1 -type f -name '*.qvnc' -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -d' ' -f1)
[[ "$nonce_hash_after_write" != "$nonce_hash_before_write" ]] || fail "nonce allocator record did not advance for a post-remount write"
record PASS "post-remount write advanced persistent nonce allocator record"
clean_shutdown second "$EVIDENCE/mount-second.expect.log"

record INFO "testing wrong-password rejection against the original vault; snapshotting stored files"
snapshot() { (cd "$VAULT" && find . -maxdepth 1 -type f ! -name '*.lock' -print0 | sort -z | xargs -0 -r sha256sum); }
snapshot > "$EVIDENCE/vault-before-wrong-password.sha256"
run_prompted wrong "$EVIDENCE/wrong-password.expect.log" "$BIN" "$VAULT" "$MOUNT"
if wait_supervisor 30; then wrong_status=0; else wrong_status=$?; fi
SUPERVISOR=""
snapshot > "$EVIDENCE/vault-after-wrong-password.sha256"
cmp -s "$EVIDENCE/vault-before-wrong-password.sha256" "$EVIDENCE/vault-after-wrong-password.sha256" || fail "wrong-password attempt altered stored vault files"
[[ $wrong_status != 0 ]] || fail "wrong password unexpectedly returned success"
if mountpoint -q "$MOUNT"; then fail "wrong-password attempt unexpectedly mounted the vault"; fi
grep -Eqi 'authentication|password|unlock|failed' "$EVIDENCE/wrong-password.expect.log" || fail "wrong-password response did not show an authentication failure"
record PASS "wrong password rejected (exit=$wrong_status); stored-file snapshot unchanged"

record INFO "testing signature tampering on an isolated copy of the disposable vault"
TAMPER_VAULT="$EVIDENCE/tamper-signature-vault"
mkdir "$TAMPER_VAULT"
cp -a "$VAULT/." "$TAMPER_VAULT/"
python3 - "$TAMPER_VAULT/$PROBE_BASE.qvsg" <<'PY'
import pathlib, sys
p=pathlib.Path(sys.argv[1]); b=bytearray(p.read_bytes()); b[-1]^=1; p.write_bytes(b)
PY
TAMPER_MOUNT="$EVIDENCE/tamper-signature-mount"
mkdir "$TAMPER_MOUNT"
export QV_PASSWORD_FIFO="$FIFO" QV_EXPECT_TRANSCRIPT="$EVIDENCE/tamper-signature.expect.log" QV_CHILD_PID_FILE="$EVIDENCE/tamper-signature.pid"
rm -f "$FIFO"; mkfifo -m 600 "$FIFO"
/usr/bin/expect "$EXPECT" mount "$BIN" "$TAMPER_VAULT" "$TAMPER_MOUNT" >"$EVIDENCE/tamper-signature.expect.log" 2>&1 & tamper_supervisor=$!
exec 3>"$FIFO"; printf '%s\n' "$PASS" >&3; exec 3>&-
unset QV_PASSWORD_FIFO QV_EXPECT_TRANSCRIPT QV_CHILD_PID_FILE
tamper_mounted=0
for _ in $(seq 1 300); do
    if mountpoint -q "$TAMPER_MOUNT"; then tamper_mounted=1; break; fi
    kill -0 "$tamper_supervisor" 2>/dev/null || break
    sleep 0.1
done
if [[ $tamper_mounted == 1 ]]; then
    set +e
    cat "$TAMPER_MOUNT/tamper-probe.txt" >"$EVIDENCE/tamper-read.out" 2>"$EVIDENCE/tamper-read.err"
    tamper_read_status=$?
    set -e
    [[ $tamper_read_status != 0 ]] || fail "tampered signature record was accepted"
    [[ ! -s "$EVIDENCE/tamper-read.out" ]] || fail "tampered read returned plaintext bytes"
    timeout 10s fusermount3 -u "$TAMPER_MOUNT" >>"$LOG" 2>&1 || fail "could not unmount tamper test mount"
    for _ in $(seq 1 100); do mountpoint -q "$TAMPER_MOUNT" || break; sleep 0.1; done
    mountpoint -q "$TAMPER_MOUNT" && fail "tamper test mount remained mounted"
    for _ in $(seq 1 200); do kill -0 "$tamper_supervisor" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$tamper_supervisor" 2>/dev/null && fail "tamper test process failed to exit"
    set +e; wait "$tamper_supervisor"; tamper_exit=$?; set -e
    [[ $tamper_exit == 0 ]] || fail "tamper test clean shutdown failed (exit=$tamper_exit)"
    grep -Fq 'QuantumVault unmounted and vault session locked.' "$EVIDENCE/tamper-signature.expect.log" || fail "tamper test shutdown confirmation missing"
    record PASS "tampered ML-DSA signature failed closed on read; no bytes returned; isolated-copy mount shut down cleanly"
else
    for _ in $(seq 1 200); do kill -0 "$tamper_supervisor" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$tamper_supervisor" 2>/dev/null && fail "signature-rejected mount process did not exit"
    set +e; wait "$tamper_supervisor"; tamper_exit=$?; set -e
    [[ $tamper_exit != 0 ]] || fail "tampered signature startup unexpectedly succeeded"
    ! mountpoint -q "$TAMPER_MOUNT" || fail "signature-rejected mount remained mounted"
    grep -Fq 'ML-DSA-65 signature verification failed' "$EVIDENCE/tamper-signature.expect.log" || fail "signature rejection lacked verification error"
    record PASS "tampered ML-DSA signature rejected during unlock before mount; no plaintext path was exposed"
fi

record INFO "testing AES-256-GCM DEK-wrapping authentication on a separate isolated copy"
DEK_VAULT="$EVIDENCE/tamper-dek-vault"
mkdir "$DEK_VAULT"
cp -a "$VAULT/." "$DEK_VAULT/"
python3 - "$DEK_VAULT/$PROBE_BASE.qvdk" <<'PY'
import pathlib, sys
p=pathlib.Path(sys.argv[1]); b=bytearray(p.read_bytes()); b[-1]^=1; p.write_bytes(b)
PY
DEK_MOUNT="$EVIDENCE/tamper-dek-mount"
mkdir "$DEK_MOUNT"
rm -f "$FIFO"; mkfifo -m 600 "$FIFO"
export QV_PASSWORD_FIFO="$FIFO" QV_EXPECT_TRANSCRIPT="$EVIDENCE/tamper-dek.expect.log" QV_CHILD_PID_FILE="$EVIDENCE/tamper-dek.pid"
/usr/bin/expect "$EXPECT" mount "$BIN" "$DEK_VAULT" "$DEK_MOUNT" >"$EVIDENCE/tamper-dek.expect.log" 2>&1 & dek_supervisor=$!
exec 3>"$FIFO"; printf '%s\n' "$PASS" >&3; exec 3>&-
unset QV_PASSWORD_FIFO QV_EXPECT_TRANSCRIPT QV_CHILD_PID_FILE
dek_mounted=0
for _ in $(seq 1 300); do
    if mountpoint -q "$DEK_MOUNT"; then dek_mounted=1; break; fi
    kill -0 "$dek_supervisor" 2>/dev/null || break
    sleep 0.1
done
if [[ $dek_mounted == 1 ]]; then
    set +e
    cat "$DEK_MOUNT/tamper-probe.txt" >"$EVIDENCE/dek-tamper-read.out" 2>"$EVIDENCE/dek-tamper-read.err"
    dek_read_status=$?
    set -e
    [[ $dek_read_status != 0 ]] || fail "tampered DEK authentication tag was accepted"
    [[ ! -s "$EVIDENCE/dek-tamper-read.out" ]] || fail "tampered DEK read returned plaintext bytes"
    timeout 10s fusermount3 -u "$DEK_MOUNT" >>"$LOG" 2>&1 || fail "could not unmount DEK tamper test mount"
    for _ in $(seq 1 100); do mountpoint -q "$DEK_MOUNT" || break; sleep 0.1; done
    mountpoint -q "$DEK_MOUNT" && fail "DEK tamper test mount remained mounted"
    for _ in $(seq 1 200); do kill -0 "$dek_supervisor" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$dek_supervisor" 2>/dev/null && fail "DEK tamper test process failed to exit"
    set +e; wait "$dek_supervisor"; dek_exit=$?; set -e
    [[ $dek_exit == 0 ]] || fail "DEK tamper test clean shutdown failed (exit=$dek_exit)"
    grep -Fq 'QuantumVault unmounted and vault session locked.' "$EVIDENCE/tamper-dek.expect.log" || fail "DEK tamper test shutdown confirmation missing"
    record PASS "tampered AES-GCM wrapped DEK failed closed on read; no bytes returned; isolated-copy mount shut down cleanly"
else
    for _ in $(seq 1 200); do kill -0 "$dek_supervisor" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$dek_supervisor" 2>/dev/null && fail "DEK-rejected mount process did not exit"
    set +e; wait "$dek_supervisor"; dek_exit=$?; set -e
    [[ $dek_exit != 0 ]] || fail "tampered DEK startup unexpectedly succeeded"
    ! mountpoint -q "$DEK_MOUNT" || fail "DEK-rejected mount remained mounted"
    grep -Fq 'DEK authentication failed' "$EVIDENCE/tamper-dek.expect.log" || fail "DEK rejection lacked AES-GCM authentication error"
    record PASS "tampered AES-GCM wrapped DEK rejected during mount startup; no mount or plaintext path was exposed"
fi

printf 'evidence_directory=%s\n' "$EVIDENCE"
record PASS "ALL IMPLEMENTED FUSE ACCEPTANCE STAGES PASSED"
