# QuantumVault Architecture

## Purpose

QuantumVault is an educational Linux FUSE prototype for transparent encryption at rest. The mount binary unlocks a vault, constructs `EncryptedQuantumVaultFs`, and serves filesystem operations through the encrypted backing-store adapter. The old in-memory `QuantumVaultFs` remains for its original tests; it is not used by the mount binary.

## Components

```mermaid
flowchart LR
  App[Application] --> Fuse[FUSE]
  Fuse --> Fs[EncryptedQuantumVaultFs]
  Fs --> Adapter[EncryptedBackingStore]
  Adapter --> Manifest[Encrypted authenticated manifest]
  Adapter --> Data[Opaque encrypted file and directory records]
  Password --> Argon[Argon2id]
  Argon --> HKDF[HKDF-SHA-256]
  HKDF --> Manifest
  KEM[ML-KEM-768 encapsulation] -->|shared secret| Wrap[HKDF DEK wrapping key]
  Wrap --> DEK[Per-file DEK]
  DEK[Per-file DEK] --> AES[AES-256-GCM chunk encryption]
  AES --> Data
  Data --> Digest[SHA-256 encrypted record digest]
  Digest --> DSA[ML-DSA-65 signature]
  DSA --> Data
  Counter[Persistent nonce state] --> AES
```

`src/filesystem/encrypted.rs` owns in-memory inode/name indexes, FUSE attributes, open handles, and pending dirty file buffers. `src/filesystem/backing_store.rs` maps manifest records to opaque file IDs and delegates DEK wrapping, nonce allocation, encrypted file records, and atomic replacement. Directory entries are encoded into authenticated manifest names with parent inode IDs; directory attributes are stored in encrypted marker files. On unlock, both indexes are rebuilt from the decrypted manifest and directory metadata records.

## Key and data flow

1. New-vault initialization creates ML-KEM-768 and ML-DSA-65 keypairs. The private keys are protected in separate `.qvpk` records using password-derived AES-256-GCM keys. The ML-KEM public key and encapsulation ciphertext are stored in `mlkem_state.qvkm`; the ML-DSA public key is stored in `mldsa_public.qvdp`.
2. Unlock derives password key material with Argon2id and purpose-separated subkeys with HKDF-SHA-256. The derived manifest key authenticates/decrypts `manifest.qvmf`. ML-KEM decapsulation recovers the shared secret and HKDF derives the DEK-wrapping key.
3. Each regular file gets its own random DEK, wrapped under that KEM-derived key and stored as `.qvdk`.
4. File content is encrypted in chunks with AES-256-GCM. AAD binds format version, vault ID, file ID, chunk size/index, plaintext length, and final-chunk state.
5. Per-file nonce counters are durably advanced before encryption. The backing-store snapshot path reserves the known number of chunk nonces in one atomic metadata update. A crash can waste reserved values; they are never reused.
6. A FUSE write edits an in-memory dirty buffer. `flush`, `fsync`, `release`, and the FUSE `destroy` callback encrypt the complete file to a restrictive temporary record, sync it, and atomically replace the old ciphertext. `Drop` retries remaining commits. The mount process checks the final shutdown result and exits unsuccessfully if dirty data could not be committed.
7. On commit, the backing store signs a domain-separated SHA-256 digest of the encrypted `.qvlt` bytes, bound to the vault ID and file ID, and atomically persists a `.qvsg` signature record.
8. Reads verify the ML-DSA signature before AES-GCM decryption, then decrypt and authenticate the complete encrypted record into a secret buffer before FUSE returns requested bytes.

## Algorithms and actual role

- **Argon2id** derives password-based material for vault unlock.
- **HKDF-SHA-256** derives purpose-separated vault keys.
- **AES-256-GCM** protects manifest records, wrapped DEKs, directory metadata, and file chunks.
- **ML-KEM-768** is used through length-checked liboqs FFI for vault key establishment. Its shared secret derives the DEK-wrapping key; AES-GCM still encrypts file data.
- **ML-DSA-65** is used through liboqs FFI to sign encrypted record digests and verify them before returning plaintext. It does not sign the manifest.
- Legacy vaults without PQC key records use their original password-derived wrapping key and have no ML-DSA signatures. Empty legacy vaults can be upgraded; non-empty vault migration is not implemented.

## FUSE operations and limits

Implemented callbacks include lookup, getattr, readdir, open, create, read, write, flush, fsync, release, setattr/truncate, unlink, mkdir, rmdir, and rename. Rename rejects an existing destination and unsupported flags. The filesystem uses a single mounted root directory, supports nested directories, and does not implement full POSIX semantics such as symlinks, hard links, broad xattrs, or persistent file ownership/mode/timestamp metadata. Directory attributes are persisted encrypted; regular-file attributes are recreated with defaults on remount.

Writes buffer full file contents in memory and replace the whole encrypted record at commit. This avoids quadratic encrypt-and-replace work for each small FUSE write callback, but memory and final commit cost remain proportional to file size. A process crash before pending dirty data is committed can lose those writes. A failure syncing the parent directory after atomic rename has an ambiguous result: the new valid ciphertext may already be published even though the operation reports failure.

## Security boundaries and recovery

- No plaintext staging file is created in the vault backing directory.
- ML-DSA signature and AES-GCM authentication failures fail closed; FUSE read returns no requested plaintext until the signature and all chunks authenticate.
- Missing DEKs or nonce state fail closed. Nonce state must never be recreated for an existing file.
- Atomic ciphertext replacement preserves the previous ciphertext on failure before rename.
- Manifest revision checks detect concurrent stale writers, and a mount lock restricts the vault to one active FUSE mount.
- There is no trusted external rollback anchor. An attacker able to restore the entire vault directory to an older consistent snapshot can roll back manifest and nonce state together.
- Nonce-state records currently use an unkeyed SHA-256 checksum. This catches accidental corruption but an attacker with backing-store write access can alter a counter and recompute the checksum; keyed nonce-state authentication is not implemented.
- Passwords, DEKs, and plaintext buffers are zeroized where implemented, though process memory and swap remain outside this prototype's control.
- This project has not had an independent security audit and is not certified for production use.

## Validation status

The source contains unit and regression tests for crypto records, PQC key round trips, signature tampering, nonce persistence, encrypted filesystem mutations, directory hierarchy remounts, and fragmented large writes. Fresh Linux FUSE mount/remount acceptance passed on Kali on 2026-12-17 with FUSE 3 and liboqs. A Windows build or test result does not validate Linux FUSE behavior.
