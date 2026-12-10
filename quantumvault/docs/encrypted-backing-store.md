# Encrypted Backing-Store Adapter (`src/filesystem/backing_store.rs`)

**Milestone:** FUSE Integration Milestone 2 (Encrypted Backing-Store Adapter)
**Status:** Implemented (`src/filesystem/backing_store.rs`); **`QuantumVaultFs` FUSE operations remain unencrypted and untouched.**

## 1. Overview

`EncryptedBackingStore` coordinates `VaultSession` (Milestone 1), `dek`, `nonce`, `file_crypto`, and `storage` to provide whole-file encrypted persistence using opaque `file_id` filenames:

- `<file_id_hex>.qvdk` — AES-256-GCM wrapped per-file DEK.
- `<file_id_hex>.qvnc` — Persistent `NonceDomain::FileChunk` counter state bound to `vault_id` and `dek.key_id()`.
- `<file_id_hex>.qvlt` — Chunked AES-256-GCM encrypted file payload.
- `dek_wrapping.qvnc` — Vault-wide `NonceDomain::DekWrapping` counter state.

User-supplied filenames appear only inside the encrypted `manifest.qvmf`, never as backing-store filenames.

## 2. Operations & In-Memory Encryption

- **`create_file(session, name)`:** Registers `(name, ino, file_id)` in `VaultSession`, generates and wraps a fresh 256-bit DEK (`dek::generate_and_save_file_dek`), initializes `<file_id>.qvnc`, and atomically writes an authenticated empty `.qvlt` record. Rolls back manifest registration and partial files on failure.
- **`write_file(session, file_id, plaintext)`:** Acquires `<file_id>.qvlt.lock` (`flock(LOCK_EX)` on Unix), unwraps `<file_id>.qvdk`, opens `<file_id>.qvnc` (never resetting or recreating it), streams `plaintext` from memory (`Cursor`) into a `0o600` `.qvlt` temp file via `file_crypto::encrypt_stream`, syncs, and atomically renames over `<file_id>.qvlt`. Failed writes leave the previous valid `.qvlt` untouched.
- **`read_file(session, file_id)`:** Acquires `<file_id>.qvlt.lock`, unwraps `<file_id>.qvdk`, and decrypts `<file_id>.qvlt` entirely in memory via `file_crypto::decrypt_stream` into `SecretBytes` (zeroized on drop). Any authentication or format failure zeroizes partial buffers and fails closed.
- **No Plaintext on Disk:** Plaintext bytes are never written to temporary or staging files on disk.

## 3. Open-Handle Deletion Semantics

- `open_file(session, name)` increments an in-memory open-handle reference count for `file_id`.
- `delete_file(session, name)` removes `name` from `manifest.qvmf` immediately. If `open_count == 0`, it deletes `.qvlt`, `.qvdk`, `.qvnc`, and lock files immediately; if open handles exist, deletion is deferred until the final `close_file(file_id)` call.

## 4. Security Limitations

- **FUSE Not Connected Yet:** `QuantumVaultFs` does not call `EncryptedBackingStore` yet.
- **Whole-File Replacement:** `write_file` replaces the entire `.qvlt` file atomically rather than performing partial-chunk in-place overwrites.
- **No Full-Store Rollback Protection:** Local backing-store files cannot detect restoration of an older filesystem snapshot without a trusted external anchor.
- **Unix Locking:** Cross-process `flock(LOCK_EX)` advisory locks apply to Unix targets only.
