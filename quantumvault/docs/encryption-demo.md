# QuantumVault Standalone Encryption Demonstration

## Overview

`quantumvault-demo` (`src/bin/quantumvault-demo.rs`) is a standalone terminal demonstration of QuantumVault's Day 15 chunked AES-256-GCM encryption engine. It performs **real** encryption, decryption, byte-for-byte round-trip verification, and ciphertext tampering detection using the existing Rust cryptographic modules:

- `quantumvault::dek::DataEncryptionKey` (Day 14)
- `quantumvault::nonce::NonceAllocator` with `NonceDomain::FileChunk` (Day 13)
- `quantumvault::file_crypto::{encrypt_file, decrypt_file, DEFAULT_CHUNK_SIZE}` (Day 15)
- `quantumvault::key_manager::fill_random` (Day 11)
- `quantumvault::storage` (Day 12 atomic temporary-file creation and publication)

> **Important Scope Note:** This binary demonstrates the **standalone** `.qvlt` encryption engine. Encrypted FUSE writes remain **disabled** in `QuantumVaultFs`; this demo does not mount or write through FUSE.

## Build and Run

From the QuantumVault Rust project directory (`quantumvault/`):

```bash
cargo build --bin quantumvault-demo
cargo run --bin quantumvault-demo -- <input-file-path>
```

Example:

```bash
cargo run --bin quantumvault-demo -- docs/architecture.md
```

## Outputs: `.qvlt` File and Persistent `.qvnc` Nonce State

Each run creates an isolated directory `quantumvault-demo-output/run-<timestamp>-<pid>/` containing:
- `encrypted.qvlt` — the actual versioned `.qvlt` encrypted file (50-byte header + per-chunk 24-byte header + AES-256-GCM ciphertext and 16-byte authentication tag).
- `file_chunks.qvnc` — the persistent 83-byte `NonceAllocator` state (`NonceDomain::FileChunk`) bound to `vault_id` and `dek.key_id()`, updated atomically on disk before each chunk is encrypted.
- `recovered.txt` — the authenticated, byte-for-byte verified decrypted output.
- `tampered.qvlt` — a separate copy of `encrypted.qvlt` with 1 bit flipped inside the first chunk's ciphertext region; attempting to decrypt it fails closed without publishing any plaintext output.

## Demo Stages

1. **Prepare Input:** Validates that `<input-file-path>` exists and is a regular file, then creates an isolated run directory under `quantumvault-demo-output/run-<timestamp>-<pid>/` without modifying the original file.
2. **Generate Cryptographic Material:** Generates a fresh 256-bit `DataEncryptionKey`, non-zero 128-bit `vault_id` and `file_id`, and initializes a persistent `.qvnc` `NonceAllocator` under `NonceDomain::FileChunk` bound to `vault_id` and `dek.key_id()`. No secret values are printed.
3. **Encrypt (`.qvlt`):** Encrypts the input file using `file_crypto::encrypt_file` with `DEFAULT_CHUNK_SIZE` (65,536 bytes) and persistent nonce reservation, writing `encrypted.qvlt`.
4. **Decrypt:** Authenticates and decrypts `encrypted.qvlt` using `file_crypto::decrypt_file` into `recovered.txt` via a temporary file and atomic rename.
5. **Verify Round Trip:** Compares the original input file and `recovered.txt` byte-for-byte and reports sizes, chunk count, and match result.
6. **Tampering Demonstration:** Copies `encrypted.qvlt` to `tampered.qvlt`, flips 1 bit inside the first chunk's ciphertext region (at byte offset `QVLT_HEADER_SIZE + QVLT_CHUNK_HEADER_SIZE` = 74), and runs `decrypt_file`. AES-256-GCM authentication fails with `FileCryptoError::Authentication`, temporary files are cleaned up, no plaintext output is published, and `encrypted.qvlt` remains untouched.
7. **Summary Report:** Prints a concise summary of all paths, parameters, and `PASS`/`FAIL` verification results.

## Expected Output

```text
QUANTUMVAULT ENCRYPTION DEMO
----------------------------
Input file: <input-file-path>
Encrypted file: quantumvault-demo-output/run-.../encrypted.qvlt
Recovered file: quantumvault-demo-output/run-.../recovered.txt
Encryption algorithm: AES-256-GCM
Chunk size: 65536 bytes
Chunk count: <N>
Nonce allocation: Persistent
Round-trip verification: PASS
Tampering detection: PASS

DEMO COMPLETE
```

## What This Demo Does NOT Prove & Security Limitations

- **Not FUSE-Integrated:** This is a standalone encryption demonstration; encrypted FUSE filesystem writes remain disabled in `QuantumVaultFs`.
- **Not Connected to Dashboard Live API:** The React presentation dashboard does not claim to be connected to this standalone CLI binary.
- **Ephemeral In-Memory DEK:** For self-contained demonstration, the fresh per-file DEK is held in `SecretBytes` in memory rather than wrapped to `.qvdk` via a full password/ML-KEM vault unlock flow.
- **No Full Backing-Store Rollback Protection:** Local `.qvnc` persistence cannot detect full filesystem snapshot rollback without an external trusted anchor.
- **Unix File Locking:** Cross-process `.qvnc` locking relies on `flock(LOCK_EX)` on Unix targets.
- **Educational Prototype:** Not formally audited or certified for production use.


## Current website and mount status (verified 2026-12-17)

The website's default workspace is a browser-only simulation. Its Live Rust lab uses the separate local HTTP API for AES-256-GCM round trips and does not write through FUSE. Fresh disposable-vault FUSE mount/remount acceptance passed on Kali; see the preserved release-audit evidence directory. The demo binary remains standalone and does not mount FUSE.
