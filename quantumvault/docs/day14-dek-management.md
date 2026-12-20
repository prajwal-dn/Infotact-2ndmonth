# Day 14 — Per-File DEK Generation, Wrapping and Recovery

## Objective
Design, implement, test, and document the per-file Data Encryption Key (DEK) lifecycle (`src/dek/mod.rs`), covering cryptographically random 256-bit DEK generation, AES-256-GCM wrapping using `KeyPurpose::DekWrapping` and `NonceDomain::DekWrapping`, strict `.qvdk` record serialization, atomic persistence, and fail-closed recovery.

## Architecture & Implementation
- **Module:** `src/dek/mod.rs` (exported via `pub mod dek;` in `src/lib.rs`).
- **DEK Generation (`DataEncryptionKey`):**
  - Generates 256-bit (32-byte) keys using `key_manager::random_bytes(32)` (OS-backed `getrandom`).
  - Backed by `SecretBytes` so key material is zeroized on drop and redacted in `Debug` output.
- **Wrapping Key (`DekWrappingKey`):**
  - Derived via HKDF-SHA-256 using `KeyPurpose::DekWrapping` (`b"QuantumVault/v1/dek-wrapping"`), maintaining cryptographic separation from `VaultMaster`, `KemPrivateKeyProtection`, and `DsaPrivateKeyProtection`.
- **Nonce Allocator Integration:**
  - `wrap_dek()` obtains wrapping nonces exclusively from `NonceAllocator::allocate_nonce()`.
  - Programmatically verifies `allocator.domain() == NonceDomain::DekWrapping`, `allocator.vault_id() == vault_id`, and `allocator.key_id() == wrapping_key_id` (via new read-only getters on `NonceAllocator` in `src/nonce/mod.rs`).
  - Independent random wrapping nonces are never generated.
- **Authenticated Encryption & AAD:**
  - AES-256-GCM encrypts the 32-byte DEK with 128-bit authentication tag.
  - Deterministic AAD binds: `"QuantumVault/wrapped-dek/" || version (2B BE) || vault_id (16B) || file_id (16B) || wrapping_key_id (16B) || "QuantumVault/v1/dek-wrapping/" || "aes-256-gcm"`.
  - `unwrap_dek()` reconstructs the exact AAD and fails closed on any identity/format mismatch or authentication failure.
- **Wrapped DEK Record Format (`.qvdk`):**
  - 72-byte fixed header (`QVDK` magic, `u16` version `1`, 16-byte `vault_id`, 16-byte `file_id`, 16-byte `wrapping_key_id`, 1-byte `purpose`, 1-byte `algorithm`, 12-byte `nonce`, `u32` BE `ciphertext_len = 48`) + 48-byte ciphertext/tag (120 bytes total).
  - Strict parsing rejects oversized (> 1024 bytes), truncated, non-matching length, zero-ID, invalid magic, unsupported version/purpose/algorithm records.
- **Atomic Persistence & Recovery:**
  - `generate_and_save_file_dek()` and `save_new_wrapped_dek_record()` use `storage::atomic_write()` (`0600` on Unix) and fail closed with `RecordAlreadyExists` if the target file already exists, preventing silent DEK regeneration.
  - `replace_wrapped_dek_record()` supports explicit atomic replacement (e.g. wrapping key rotation).
  - `load_wrapped_dek_record()` and `load_and_unwrap_dek()` fail closed on missing, corrupted, or tampered records.

## Security Assumptions & Limitations
- **No Filesystem Chunk Encryption Yet:** Wrapped DEK persistence does not provide encrypted file contents or writable encrypted FUSE operations (planned for Day 15+).
- **Non-Unix Locking Limitation:** `NonceAllocator` uses Unix `flock(LOCK_EX)` for cross-process safety; non-Unix targets do not provide equivalent OS-level locking.
- **Full-Store Rollback:** Local durable counters and `.qvdk` records do not protect against restoration of an older full backing-store snapshot without a trusted external anchor.

## Test Coverage
Added 20 unit tests in `src/dek/mod.rs` (plus `atomic_create_new_refuses_overwrite` in `src/storage/mod.rs`) covering:
1. 32-byte non-zero random DEK generation and redacted `Debug` formatting.
2. Independent DEKs generated for different files.
3. Wrap/unwrap round trip verifying `NonceAllocator` counter advancement and prefix binding.
4. Persistence and recovery across allocator drop/reopen (restart simulation).
5. Unix `0600` file permissions and absence of plaintext DEK on disk.
6. Absence of plaintext DEK in serialized `.qvdk` records.
7. Rejection of wrong wrapping key (`Authentication`).
8. Rejection of mismatched `vault_id`, `file_id`, and `wrapping_key_id`.
9. Rejection of tampered ciphertext and tampered nonce (`Authentication`).
10. Rejection of invalid magic, unsupported version, zero identifiers, unsupported purpose, and unsupported algorithm.
11. Rejection of truncated header, truncated ciphertext, trailing bytes, and oversized records (> 1024 bytes).
12. Fail-closed `MissingRecord` on absent `.qvdk` file.
13. Duplicate file-record initialization refusal (`RecordAlreadyExists`) without consuming a nonce or overwriting the existing DEK.
14. Deterministic atomic-persistence failure and nonce-allocation failure injection, plus wrong-domain allocator rejection (`InvalidNonceDomain`) and atomic record replacement (`replace_wrapped_dek_record`).
