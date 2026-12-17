# Vault Unlock & Persistent Manifest (`src/vault/mod.rs`)

- **Milestone:** FUSE Integration Milestone 1 (Vault Unlock & Persistent Manifest)
- **Status:** Implemented and used by the encrypted FUSE mount; fresh Kali mount/remount acceptance passed on 2026-12-17.

## 1. Overview

`src/vault/mod.rs` provides:
- Cryptographically random 16-byte `vault_id` generation and persistence (`vault.qvvt`).
- Password-based unlock using Argon2id (`key_manager::derive_password_key`) and HKDF-SHA-256 (`KeyPurpose::VaultMaster`, `KeyPurpose::ManifestProtection`, `KeyPurpose::DekWrapping`).
- In-memory secret protection via `SecretBytes` and `DekWrappingKey` with immediate zeroization on `VaultSession::lock()` or `Drop`, and redacted `Debug` output.
- AES-256-GCM authenticated persistence of `VaultManifest` (`manifest.qvmf`), mapping filenames, inode numbers, immutable 16-byte `file_id`s, and `next_ino`.

## 2. Key Derivation & Unlock Flow

1. **Initialization (`VaultSession::init`):**
   - Fails closed with `VaultError::AlreadyExists` if `vault.qvvt` or `manifest.qvmf` already exists.
   - Generates non-zero `vault_id` (16B) and `argon2_salt` (16B).
   - Derives `password_key = derive_password_key(password, argon2_salt)`.
   - Derives `vault_master = derive_subkey(password_key, vault_id, KeyPurpose::VaultMaster)`.
   - Derives `manifest_key = derive_subkey(vault_master, vault_id, KeyPurpose::ManifestProtection)`.
   - Derives `dek_wrapping_key = DekWrappingKey::derive(vault_master, vault_id)`.
   - Atomically creates `vault.qvvt` and the initial encrypted `manifest.qvmf` via `storage::atomic_create_new` (`0600` on Unix).
2. **Unlock (`VaultSession::unlock`):**
   - Reads and strictly parses `vault.qvvt` (`MissingVault` if absent; never regenerates a replacement `vault_id` on corruption).
   - Reads and parses `manifest.qvmf` (`MissingManifest` if absent) and verifies `vault_id` match.
   - Re-derives `manifest_key` from `password` and authenticates `manifest.qvmf` via AES-256-GCM.
   - Wrong passwords fail with `VaultError::AuthenticationFailed` without altering any files on disk.
3. **Lock (`VaultSession::lock`):**
   - Drops `UnlockedSecrets` (zeroizing `vault_master`, `manifest_key`, and `dek_wrapping_key` in memory) and transitions `VaultSession` to locked (`VaultError::VaultLocked` on subsequent secret/manifest operations).

## 3. Manifest Format & Invariants

See [file-format.md](file-format.md) Section 18 for the exact binary layouts of `vault.qvvt` and `manifest.qvmf`.

- Each `save_manifest` derives a unique per-save 256-bit AEAD key via `HKDF-SHA-256(manifest_key, record_salt, "QuantumVault/v1/manifest-record")` using a fresh 16-byte `record_salt` and 12-byte random nonce, avoiding nonce reuse under `manifest_key`.
- `VaultManifest::validate()` strictly rejects:
  - Unsupported versions or flags.
  - Zero `vault_id` or `file_id`.
  - Invalid inodes (`< 2` or `>= next_ino`).
  - Duplicate filenames, duplicate inodes, or duplicate `file_id`s.
  - Empty, oversized (`> 255` bytes), `.` / `..`, or path-traversal filenames (`/`, `\`, `\0`).

## 4. Persistence, Concurrency & Recovery Guarantees

- **Cross-Process Manifest Locking:** `unlock`, `save_manifest`, `reload_manifest`, `register_file`, and `remove_file` acquire an exclusive Unix `flock(LOCK_EX)` advisory lock on `manifest.qvmf.lock` (`0o600`), releasing it automatically on every success and error path.
- **Revision Conflict Detection:** Before any manifest write (`save_manifest`, `register_file`, `remove_file`), `VaultSession` re-reads and authenticates `manifest.qvmf` under the lock and verifies `disk_manifest.revision == self.manifest.revision`. Stale sessions fail closed with `VaultError::RevisionConflict` without overwriting newer updates or allocating duplicate inodes.
- **Ambiguous Persistence Failure Handling:** If `write_atomic` fails (e.g., `fs::rename` succeeded on disk before parent-directory `sync_all` failed), `VaultSession` sets `reconciliation_required = true` (`needs_reconciliation()`) and rejects further manifest writes with `VaultError::ReconciliationRequired` until `reload_manifest()` authenticates and loads the actual on-disk state.
- **Initialization Recovery Semantics:** `VaultSession::init` acquires an exclusive initialization lock on `vault.qvvt.lock`. If `vault.qvvt` is created by that attempt but `manifest.qvmf` creation fails, only the `vault.qvvt` created by that attempt is cleaned up before releasing the lock, preventing orphaned vaults without ever deleting an existing or concurrent vault.
- **Missing Entry Error Semantics:** `remove_file` returns `VaultError::EntryNotFound` for valid absent filenames while keeping `VaultError::InvalidFilename` and `VaultError::MalformedManifest` distinct.

## 5. Remaining Limitations

- **Unix-Only Cross-Process Locking:** Advisory `flock(LOCK_EX)` locking applies to Unix targets; non-Unix targets do not provide cross-process lock serialization.
- **No Full Backing-Store Rollback Protection:** Local `.qvvt`/`.qvmf` files cannot detect an attacker restoring an older snapshot of the entire backing directory; that requires an external trusted anchor.
- The original `QuantumVaultFs` remains an in-memory MVP; the production mount binary uses `EncryptedQuantumVaultFs` and this `VaultSession` implementation.
