#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
BIN="$ROOT/target/debug/quantumvault-mount"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)-$$"
EVIDENCE="$HOME/quantumvault-fuse-performance-$STAMP"
VAULT="$EVIDENCE/vault"; MOUNT="$EVIDENCE/mount"
INPUT="$EVIDENCE/input-10MiB.bin"; FIFO="$EVIDENCE/password.fifo"
EXPECT="$EVIDENCE/prompt.exp"; LOG="$EVIDENCE/benchmark.log"
mkdir -m 700 "$EVIDENCE" "$VAULT" "$MOUNT"
exec > >(tee -a "$LOG") 2>&1
PASS="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
OWNED=0; SUPERVISOR=""; MPID=""
record() { printf '%s %s\n' "$1" "$2"; }
fail() { record FAIL "$*"; exit 1; }
cleanup() {
    rc=$?; trap - EXIT INT TERM
    if [[ $OWNED == 1 ]] && mountpoint -q "$MOUNT"; then
        for _ in $(seq 1 10); do timeout 10s fusermount3 -u "$MOUNT" >>"$LOG" 2>&1 && break; mountpoint -q "$MOUNT" || break; sleep .5; done
    fi
    if [[ -n "$SUPERVISOR" ]]; then
        for _ in $(seq 1 200); do kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
        if kill -0 "$SUPERVISOR" 2>/dev/null; then record FAIL "mount supervisor remains active"; rc=1; fi
    fi
    rm -f "$FIFO"
    printf 'evidence_directory=%s\ncompletion_status=%s\nfinal_exit_code=%s\n' "$EVIDENCE" "$([[ $rc == 0 ]] && echo COMPLETE || echo INCOMPLETE)" "$rc"
    exit "$rc"
}
trap cleanup EXIT

cat >"$EXPECT" <<'EOF'
#!/usr/bin/expect -f
set timeout 60
log_user 1
log_file -noappend $env(QV_TRANSCRIPT)
set fifo [open $env(QV_FIFO) r]
set mode [lindex $argv 0]
set command [lrange $argv 1 end]
spawn -noecho {*}$command
if {$mode eq "init"} {
  expect -exact "New vault password: "; gets $fifo value; send -- "$value\r"; set value ""
  expect -exact "Confirm password: "; gets $fifo value; send -- "$value\r"; set value ""
} else {
  expect -exact "Vault password: "; gets $fifo value; send -- "$value\r"; set value ""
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
  export QV_FIFO="$FIFO" QV_TRANSCRIPT="$transcript"
  /usr/bin/expect "$EXPECT" "$mode" "$@" >"$transcript" 2>&1 & SUPERVISOR=$!
  exec 3>"$FIFO"
  if [[ $mode == init ]]; then printf '%s\n%s\n' "$PASS" "$PASS" >&3; else printf '%s\n' "$PASS" >&3; fi
  exec 3>&-
  unset QV_FIFO QV_TRANSCRIPT
}
wait_supervisor() {
  seconds=$1
  for ((i=0; i<seconds*10; i++)); do kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
  kill -0 "$SUPERVISOR" 2>/dev/null && return 124
  set +e; wait "$SUPERVISOR"; s=$?; set -e; SUPERVISOR=""; return "$s"
}
snapshot() {
  python3 - "$MPID" "$1" <<'PY'
import glob, json, pathlib, sys
pid, out = sys.argv[1:]
utime = stime = 0
for p in glob.glob(f'/proc/{pid}/task/*/stat'):
    raw = pathlib.Path(p).read_text(); fields = raw[raw.rfind(')')+2:].split()
    utime += int(fields[11]); stime += int(fields[12])
io = {}
for line in pathlib.Path(f'/proc/{pid}/io').read_text().splitlines():
    k, v = line.split(':'); io[k] = int(v.strip())
json.dump({'utime_ticks':utime,'stime_ticks':stime,**io}, open(out,'w'))
PY
}
measure() {
  label=$1; shift
  before="$EVIDENCE/$label.before.json"; after="$EVIDENCE/$label.after.json"
  snapshot "$before"
  python3 - "$EVIDENCE/$label.client-time.txt" "$@" <<'PY'
import resource, subprocess, sys, time
path=sys.argv[1]; cmd=sys.argv[2:]
before=resource.getrusage(resource.RUSAGE_CHILDREN); start=time.monotonic()
result=subprocess.run(cmd, check=False)
wall=time.monotonic()-start; after=resource.getrusage(resource.RUSAGE_CHILDREN)
with open(path,'w') as f:
    f.write(f'wall_sec={wall:.6f}\n')
    f.write(f'client_user_sec={after.ru_utime-before.ru_utime:.6f}\n')
    f.write(f'client_sys_sec={after.ru_stime-before.ru_stime:.6f}\n')
sys.exit(result.returncode)
PY
  snapshot "$after"
  python3 - "$label" "$before" "$after" "$EVIDENCE/$label.client-time.txt" <<'PY'
import json, pathlib, sys
label, before, after, timing = sys.argv[1:]
a=json.load(open(before)); b=json.load(open(after)); t={}
for line in pathlib.Path(timing).read_text().splitlines():
    k,v=line.split('='); t[k]=float(v)
cpu=((b['utime_ticks']-a['utime_ticks'])+(b['stime_ticks']-a['stime_ticks']))/100
client=t.get('client_user_sec',0)+t.get('client_sys_sec',0); wall=t.get('wall_sec',0)
print(f'{label}_wall_sec={wall:.3f}')
print(f'{label}_client_cpu_sec={client:.3f}')
print(f'{label}_fuse_daemon_cpu_sec={cpu:.3f}')
print(f'{label}_unaccounted_elapsed_sec={max(0,wall-client-cpu):.3f}')
for k in ('rchar','wchar','syscr','syscw','read_bytes','write_bytes'):
    print(f'{label}_daemon_{k}_delta={b.get(k,0)-a.get(k,0)}')
PY
}

record INFO "evidence=$EVIDENCE"
record INFO "host=$(uname -sr); rust=$(rustc --version); liboqs=$(pkg-config --modversion liboqs); fuse3=$(pkg-config --modversion fuse3)"
[[ -c /dev/fuse && -x "$BIN" ]] || fail "FUSE or production mount binary unavailable"
if findmnt -rn -t fuse,fuse3 | grep -q .; then fail "pre-existing FUSE mount detected; refusing benchmark"; fi
python3 - "$INPUT" <<'PY'
import os,sys
with open(sys.argv[1],'wb',buffering=0) as f:
    left=10*1024*1024
    while left:
        b=os.urandom(min(1024*1024,left)); f.write(b); left-=len(b)
    os.fsync(f.fileno())
PY
EXPECTED=$(sha256sum "$INPUT" | cut -d' ' -f1)
record INFO "input_size=$(stat -c '%s' "$INPUT") expected_sha256=$EXPECTED"
prompted init "$EVIDENCE/init.expect.log" "$BIN" --init "$VAULT"
if wait_supervisor 90; then init_status=0; else init_status=$?; fi
[[ $init_status == 0 ]] || fail "vault initialization failed ($init_status)"
grep -Fq 'Vault initialized.' "$EVIDENCE/init.expect.log" || fail "init confirmation missing"
prompted mount "$EVIDENCE/mount.expect.log" "$BIN" "$VAULT" "$MOUNT"
for _ in $(seq 1 300); do mountpoint -q "$MOUNT" && break; kill -0 "$SUPERVISOR" 2>/dev/null || break; sleep .1; done
mountpoint -q "$MOUNT" || fail "FUSE mount did not become ready"
MPID=$(pgrep -f "^$BIN $VAULT $MOUNT$" || true)
[[ -n "$MPID" ]] || fail "cannot identify unique mount process"
OWNED=1
record INFO "mount_pid=$MPID"
measure write cp "$INPUT" "$MOUNT/profile-10MiB.bin"
[[ "$(stat -c '%s' "$MOUNT/profile-10MiB.bin")" == 10485760 ]] || fail "written file size mismatch"
measure read sha256sum "$MOUNT/profile-10MiB.bin" | tee "$EVIDENCE/read-output.txt"
read_hash=$(grep -m1 -E '^[[:xdigit:]]{64}  ' "$EVIDENCE/read-output.txt" | cut -d' ' -f1)
[[ "$read_hash" == "$EXPECTED" ]] || fail "readback hash mismatch (read=$read_hash expected=$EXPECTED)"
record PASS "10MiB baseline read/write checksums match"
for _ in $(seq 1 10); do
  if timeout 10s fusermount3 -u "$MOUNT" >>"$LOG" 2>&1; then break; fi
  mountpoint -q "$MOUNT" || break
  record INFO "transient unmount error; retrying owned benchmark mount"; sleep .5
done
for _ in $(seq 1 100); do mountpoint -q "$MOUNT" || break; sleep .1; done
mountpoint -q "$MOUNT" && fail "benchmark mount did not unmount"
if wait_supervisor 30; then mount_status=0; else mount_status=$?; fi
SUPERVISOR=""
[[ $mount_status == 0 ]] || fail "mount process exit=$mount_status after unmount"
grep -Fq 'QuantumVault unmounted and vault session locked.' "$EVIDENCE/mount.expect.log" || fail "clean shutdown confirmation missing"
OWNED=0
record PASS "benchmark unmounted cleanly; process exit 0"
printf 'evidence_directory=%s\n' "$EVIDENCE"
