# Day 15: Chunked AES-256-GCM File Encryption

- **Milestone:** Day 15 — Chunked AES-256-GCM File Encryption
- **Branch:** `prajwal`
- **Module:** `src/file_crypto/mod.rs` (`.qvlt` format)
- **FUSE Writes:** Remain disabled (`QuantumVaultFs` encrypted FUSE integration is not enabled in Day 15).

## 1. Overview

Day 15 implements streaming, chunked AES-256-GCM file encryption and decryption in `src/file_crypto/mod.rs` using the `.qvlt` versioned binary format. It builds directly on:

- **Day 14 (`crate::dek`)**: Uses `DataEncryptionKey` (256-bit per-file DEK backed by `SecretBytes`) and its deterministic 128-bit `key_id()` derived via domain-separated SHA-256 (`"QuantumVault/v1/dek-key-id"`). Missing DEK records continue to fail closed (`DekError::MissingRecord`) without silent regeneration.
- **Day 13 (`crate::nonce`)**: Allocates a fresh 96-bit nonce for every chunk from `NonceAllocator` under `NonceDomain::FileChunk` (bound to `vault_id` and `dek.key_id()`), durably persisting the counter before encrypting.
- **Day 12 (`crate::storage`)**: Reuses `validate_filename` and `create_temp_file` (`0600` on Unix) for atomic file publication and cleanup on failure.

## 2. `.qvlt` Binary Format Summary

- **Header (50 bytes, big-endian):** `QVLT` magic (4B) | `version = 1` (2B) | `vault_id` (16B) | `file_id` (16B) | `chunk_size` (4B) | `chunk_count` (8B).
- **Chunk Record (`chunk_count` records):** `chunk_index` (8B BE) | `nonce` (12B) | `ciphertext_len` (4B BE) | `ciphertext || 16-byte GCM tag`.
- **Chunk Size Bounds:** `MIN_CHUNK_SIZE = 4096` (4 KiB), `DEFAULT_CHUNK_SIZE = 65536` (64 KiB), `MAX_CHUNK_SIZE = 16_777_216` (16 MiB).

See [file-format.md](file-format.md) Section 17 for the full specification.

## 3. Encryption & Nonce Flow

1. `encrypt_stream` / `encrypt_file` validates `vault_id`, `file_id`, `chunk_size`, `dek` length, and verifies `nonce_allocator` is bound to `NonceDomain::FileChunk`, `vault_id`, and `dek.key_id()`.
2. A placeholder 50-byte header is written, then plaintext is streamed in `chunk_size` slices using a reusable zeroized buffer and a 1-byte lookahead to determine `is_final`. Empty files produce one authenticated 0-byte plaintext chunk (`chunk_count = 1`, `ciphertext_len = 16`).
3. For each chunk (including the empty-file chunk), `nonce_allocator.allocate_nonce()` durably reserves and persists the counter before AES-256-GCM encryption runs.
4. Chunk AAD binds `"QuantumVault/file-chunk/"`, `version`, `vault_id`, `file_id`, `chunk_size`, `chunk_index`, `plaintext_len`, and `is_final`.
5. After all chunks are written, the header is updated with the final `chunk_count`. For `encrypt_file`, the temporary file is synced and atomically renamed into place; any error deletes the temporary file.

## 4. Safe Decryption & Recovery Behavior

- `decrypt_stream` / `decrypt_file` validates the 50-byte header, expected `vault_id`/`file_id`, and chunk bounds using checked arithmetic.
- Each chunk index is verified against `0..chunk_count` (detecting missing, duplicated, or reordered chunks), and non-final chunks must equal `chunk_size`.
- Every chunk's AES-256-GCM authentication tag and AAD are verified **before** writing plaintext to the destination stream or temporary file.
- **Generic stream caveat:** `decrypt_stream` writes to an arbitrary `Write` sink and is **not** transactional — if an earlier chunk authenticates and is written to the stream, and a later chunk fails authentication, those earlier bytes cannot be rolled back.
- **Atomic file publication:** `decrypt_file` writes only to a `0600` temporary file, syncs, and atomically renames on full success. Any authentication, format, or I/O failure deletes the temporary file and never publishes partial plaintext.

## 5. Tests (`src/file_crypto/mod.rs`)

Unit and integration tests cover:
1. Normal encryption and decryption round-trip.
2. Empty file (`chunk_count = 0`, 0 nonces allocated).
3. Small files.
4. Exact chunk-size files.
5. Multiple exact chunks.
6. Partial final chunks.
7. Wrong DEK rejection (no output published).
8. Modified ciphertext rejection.
9. Modified authentication tag rejection (no output published).
10. Modified AAD rejection (`vault_id`, `file_id`, `chunk_size`, `chunk_count` truncation).
11. Reordered chunks rejection.
12. Missing, duplicated, and trailing chunks rejection.
13. Truncated headers, chunk headers, and ciphertexts.
14. Unsupported format versions and invalid magic bytes.
15. Invalid chunk sizes, zero identifiers, and invalid ciphertext lengths.
16. Nonce allocation persistence failure (fail-closed, no output published).
17. Interrupted encryption and decryption streams with temporary-file cleanup.
18. Large-file streaming (4 MiB+ across 1025 chunks of 4096 bytes).
19. Integration with Day 14 `.qvdk` DEK wrapping/recovery, domain mismatch rejection, and fail-closed missing DEK behavior.

## 6. Known Limitations

- Encrypted FUSE writes remain disabled; `.qvlt` is not yet wired into `QuantumVaultFs`.
- `decrypt_stream` is not transactional for arbitrary `Write` outputs; callers requiring all-or-nothing publication must use `decrypt_file`.
- Cross-process nonce locking relies on `flock(LOCK_EX)` on Unix in `crate::nonce`.
- Educational prototype; not formally audited or production-certified.
