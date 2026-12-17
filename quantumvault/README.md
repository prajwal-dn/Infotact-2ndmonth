# QuantumVault

QuantumVault is an educational Linux FUSE filesystem prototype that stores files as authenticated encrypted records inside a vault directory. It demonstrates per-file data-encryption keys (DEKs), a password-protected vault manifest, persistent AES-GCM nonce allocation, and encrypted directory metadata.

## Problem and motivation

Ordinary filesystem permissions do not protect files copied from a disk image or backup. QuantumVault explores transparent encryption at the filesystem boundary: applications use a mounted directory while the backing directory contains opaque identifiers and encrypted records. It is a learning and demonstration project, not production security software.

## Features

- FUSE filesystem with lookup, attributes, directory listing, open/create/read/write, flush/fsync/release, truncate/extend, mkdir/rmdir, rename, and unlink operations.
- Nested directory and file mappings stored in the authenticated encrypted manifest; directory attributes are stored in encrypted marker records.
- AES-256-GCM chunk encryption, with complete-file authentication before FUSE reads return plaintext.
- A distinct wrapped DEK and persistent nonce state for each file.
- Atomic encrypted-record replacement; plaintext is edited in process memory and is not staged in the backing directory.
- Explicit vault initialization and password unlock in the mount program.
- ML-KEM-768 and ML-DSA-65 liboqs FFI self-tests.

## Architecture

```mermaid
flowchart TD
  App[Applications] -->|POSIX file operations| Fuse[FUSE mount]
  Fuse --> EFS[EncryptedQuantumVaultFs]
  EFS --> Store[EncryptedBackingStore]
  Store --> Manifest[Authenticated encrypted manifest]
  Store --> Records[Opaque .qvlt, .qvdk and .qvnc records]
  Unlock[Password] --> Argon[Argon2id]
  Argon --> HKDF[HKDF-SHA-256]
  HKDF --> Manifest
  DEK[Per-file DEK] -->|AES-256-GCM chunks| Records
  Nonce[Persistent nonce allocator] -->|durable range reservation| Records
  OQS[liboqs ML-KEM / ML-DSA FFI self-tests only]
```

The production vault unlock currently uses Argon2id and HKDF-SHA-256. ML-KEM and ML-DSA are FFI smoke tests and are not part of the vault unlock or file-encryption key path. See [architecture](docs/architecture.md) for details.

## Cryptographic components

| Component | Purpose in this prototype |
| --- | --- |
| Argon2id | Derives password-based key material during vault unlock. |
| HKDF-SHA-256 | Derives purpose-separated vault subkeys. |
| AES-256-GCM | Encrypts and authenticates manifest, DEKs, and file chunks. |
| Persistent per-file nonce counter | Supplies unique nonces under a file DEK; ranges are synced before use. |
| ML-KEM-768 | liboqs FFI self-test only; not integrated into vault key recovery. |
| ML-DSA-65 | liboqs FFI signature self-test only; not used to authenticate the manifest. |

## Prerequisites

Use Kali/Linux with Rust and Cargo, a C compiler, `ar`, FUSE 3 development support, liboqs headers/library, and `expect` for the acceptance script. The current `build.rs` expects liboqs under `/usr/local/include` and `/usr/local/lib`; configure the installation to match those paths. Existing setup notes are in [docs/day5-liboqs-setup.md](docs/day5-liboqs-setup.md). Check the liboqs version and installation before changing an existing system installation.

Typical Debian/Kali FUSE build prerequisites:

```bash
sudo apt update
sudo apt install build-essential pkg-config libfuse3-dev fuse3 expect
```

Install liboqs separately with its headers and shared library under the paths above. The project does not vendor liboqs. On systems that restrict unprivileged FUSE mounts, configure `/etc/fuse.conf` according to the local administrator's policy.

## Build

```bash
cargo build --all-targets
```

## Initialize, mount and unmount

Initialization must target a new/empty vault directory. It fails if a vault already exists; it will not silently reset one.

```bash
mkdir -p "$HOME/quantumvault-vault" "$HOME/quantumvault-mount"
cargo run --bin quantumvault-mount -- --init "$HOME/quantumvault-vault"
cargo run --bin quantumvault-mount -- "$HOME/quantumvault-vault" "$HOME/quantumvault-mount"
```

The mount process prompts for the password without echoing it. In another terminal, use the mounted path as a normal directory:

```bash
mkdir -p "$HOME/quantumvault-mount/demo/nested"
printf 'encrypted at rest\n' > "$HOME/quantumvault-mount/demo/nested/hello.txt"
cat "$HOME/quantumvault-mount/demo/nested/hello.txt"
find "$HOME/quantumvault-mount" -maxdepth 4 -print
```

Unmount cleanly with:

```bash
fusermount3 -u "$HOME/quantumvault-mount"
```

The encrypted backing directory contains vault/manifest records and opaque per-file data, DEK, and nonce records. Never place the mountpoint inside the backing vault directory.

## Buffered writes and clean shutdown

FUSE `write` callbacks edit a dirty per-file buffer in memory. `flush`, `fsync`, and `release` encrypt and atomically publish the complete file snapshot. The filesystem `destroy` callback commits remaining dirty buffers during orderly unmount; `Drop` retries any outstanding commits. The mount process checks the final shutdown status and exits with an error if pending data still could not be committed. `fsync` waits for encrypted file data and its parent directory update to sync. A crash, power loss, forced process kill, or storage failure can still prevent a final commit; uncommitted memory data is not recoverable in that case.

## Remount acceptance and performance check

On Kali, with the required dependencies installed, run:

```bash
bash scripts/acceptance-remount.sh
```

The script creates a unique temporary vault and mountpoint, prompts for a temporary password without echo, writes 10 MiB of random data in 4 KiB writes, calls `fsync`, records SHA-256, unmounts, checks that the process exited and the mountpoint cleared, remounts the same vault, and compares size and SHA-256. It preserves logs in a separate temporary log directory. It deletes only its own test directory after complete success; failures and interrupts preserve test data and logs. It never invokes `sudo`.

The earlier reported 10 MiB timing was about **544 seconds**. A later reported FUSE run was **1.78 seconds**. These are separate user-reported observations, not a controlled comparison reproduced by this repository. The `fragmented_ten_megabyte_writes_reserve_nonces_and_encrypt_once` Rust test measures buffered writes plus one encrypted commit and verifies exact content, SHA-256, nonce reservation, and remount persistence when the test suite is run.

## Tests and validation

```bash
cargo fmt --all --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --all-targets -- --test-threads=2
```

The source includes unit and regression tests for cryptographic records, tampering, nonce handling, nested directory remounts, and large fragmented writes. A passing unit test suite does not replace a Linux FUSE mount/unmount/remount acceptance test. Run the commands above on the configured Kali/liboqs host before presenting runtime claims.

## Security design and limits

- File and directory data are encrypted before persistence. FUSE reads authenticate every encrypted chunk before returning plaintext.
- Nonce ranges are persisted before encryption. Failed/cancelled work can consume nonce values; it must never roll them back. Current nonce metadata uses an unkeyed SHA-256 checksum, so it detects accidental corruption but does not authenticate against an attacker who edits a counter and recomputes the checksum. Protect the backing store against malicious writes; keyed nonce-state authentication remains required security work.
- Whole-file snapshots are published by atomic replacement. Buffered dirty file contents are held in memory until flush, fsync, release, or filesystem shutdown; a crash before a successful commit can lose pending writes.
- Passwords and key material are not logged; sensitive key/plaintext wrappers are zeroized where implemented.
- The manifest is authenticated and revision-checked. There is no trusted external rollback anchor, so restoring an old complete vault snapshot cannot be detected. Nonce-state checksums are unkeyed and do not stop an attacker from rewriting counters with a recomputed checksum.
- File ownership, modes, and timestamps are not persisted across remount. Directory metadata is persisted encrypted.
- Writes buffer a complete file in memory and commits re-encrypt the full file, so memory and commit cost scale with file size.
- The implemented FUSE operation set is intentionally limited. Advanced POSIX semantics, broad xattr support, symlinks, hard links, and destination-replacing rename are not provided.
- The Linux mount/remount acceptance flow has not been verified from this Windows copy. This prototype has not been independently audited or certified.

## Project structure

```text
src/filesystem/   In-memory MVP, encrypted FUSE implementation and backing adapter
src/vault/        Vault unlock, authenticated manifest and persistence
src/dek/          Per-file DEK creation and wrapping
src/nonce/        Persistent nonce allocation
src/file_crypto/  Chunked AES-256-GCM file format
src/key_manager/  Password derivation, subkeys and secret buffers
src/crypto/       liboqs C/Rust FFI smoke-test boundary
src/bin/          Mount, demo and laboratory binaries
docs/             Architecture, format, vault and setup documentation
frontend/         Demonstration dashboard; not live mount telemetry
```

## Screenshots for a project presentation

Capture real output from the Kali environment; do not use fabricated screenshots:

1. `[Screenshot placeholder: architecture diagram and repository overview]`
2. `[Screenshot placeholder: mounted filesystem showing nested directories and a read/write demonstration]`
3. `[Screenshot placeholder: actual automated test command and completed result]`
4. `[Screenshot placeholder: actual tamper-detection test showing authentication failure]`

## Future improvements

- Complete Linux acceptance coverage for mounting, remount recovery, and common application workloads.
- Persist file POSIX metadata and expand supported POSIX operations.
- Explore bounded-memory write strategies without weakening atomic publication or authentication.
- Integrate a reviewed post-quantum key-establishment protocol into the vault key hierarchy, if that becomes a project requirement.
- Add an external trusted rollback-detection anchor and obtain independent security review.

## Documentation

- [Architecture](docs/architecture.md)
- [Encrypted backing store and FUSE integration](docs/encrypted-backing-store.md)
- [File and metadata formats](docs/file-format.md)
- [Vault manifest and unlock](docs/vault-manifest.md)
