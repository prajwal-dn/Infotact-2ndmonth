# QuantumVault API Contract

**Status:** Draft — proposed interfaces, not yet implemented
**Version:** 0.1

## 1. Purpose

This document defines the planned responsibilities and interfaces
between QuantumVault modules.

The interfaces may change during implementation, but security
invariants must be preserved.

## 2. Module Responsibilities

### 2.1 Filesystem (`src/filesystem/`)

Responsible for:
- FUSE mount operations.
- File and directory metadata.
- Read and write request handling.
- Passing plaintext data to the crypto layer for encryption
  before persistent storage.
- Decrypting stored data before returning it to the caller.

Planned operations:
- lookup
- getattr
- readdir
- create
- open
- read
- write
- unlink
- release

Writes must remain disabled until the encrypted storage format
and nonce allocation policy are implemented and tested.

### 2.2 Crypto (`src/crypto/`)

Responsible for cryptographic primitives.

Planned interfaces:

- ML-KEM-768:
  - generate_keypair()
  - encapsulate()
  - decapsulate()

- ML-DSA-65:
  - generate_keypair()
  - sign()
  - verify()

- Key derivation:
  - derive_key_hkdf()

- Authenticated encryption:
  - encrypt_aes_256_gcm()
  - decrypt_aes_256_gcm()

These are conceptual operation names. Exact Rust signatures and
error types will be finalized during implementation.

### 2.3 Key Manager (`src/key_manager/`)

Responsible for:
- Vault initialization and unlocking.
- Password-based key protection using Argon2id.
- ML-KEM private-key protection.
- Persisting and recovering KEM encapsulation ciphertext.
- Deriving the vault master key through the documented hierarchy.
- Wrapping and unwrapping per-file data encryption keys.
- Protecting ML-DSA identity keys separately.

Secret material must never be logged or written to source control.

### 2.4 Storage (`src/storage/`)

Responsible for:
- Reading and writing encrypted file records.
- Persisting vault metadata.
- Persisting wrapped per-file keys.
- Handling versioned encrypted file records.
- Rejecting malformed or unsupported records.

Storage must never persist plaintext file contents.

### 2.5 CLI (`src/cli/`)

Planned commands:
- init
- mount
- unmount
- identity

The CLI must not print passwords, private keys, shared secrets,
or plaintext data encryption keys.

## 3. Cryptographic Data Flow

1. A password is processed using Argon2id.
2. The resulting protection key protects the ML-KEM private key.
3. ML-KEM decapsulation recovers the shared secret using
   persisted encapsulation ciphertext.
4. HKDF-SHA-256 derives vault key material.
5. Per-file DEKs are generated and wrapped under the vault key.
6. AES-256-GCM encrypts and authenticates file chunks.
7. ML-DSA-65 signs selected metadata or manifest objects.

ML-KEM is key establishment, not file encryption.
ML-DSA signatures do not replace AEAD authentication.

## 4. Security Invariants

- ML-KEM and ML-DSA keypairs must remain separate.
- AES-GCM nonces must never repeat with the same key.
- Nonce allocation must survive crashes and remounts without reuse.
- Vault ID, file ID, format version, and chunk index must be
  authenticated as associated data.
- Authentication failure must not return unauthenticated plaintext.
- Private keys, passwords, shared secrets, and plaintext DEKs
  must not appear in logs.
- Sensitive buffers should be zeroized where practical.

## 5. Error Handling

Planned errors include:
- InvalidInput
- UnsupportedAlgorithm
- KeyGenerationFailed
- EncapsulationFailed
- DecapsulationFailed
- SignatureVerificationFailed
- AuthenticationFailed
- InvalidRecord
- UnsupportedFormatVersion
- StorageError
- PermissionDenied

Exact error types and mappings will be defined during implementation.

## 6. Implementation Status

This document describes the intended architecture.
It does not claim that the listed operations are implemented.

Current implementation:
- Read-only FUSE prototype.
- Static hello.txt file.
- No cryptographic integration.
- No encrypted storage.
- No key persistence.


---

# As-built implementation contract (reviewed 2026-12-17)

**Status:** As-built implementation summary
**Version:** 0.3

This document describes the current Rust prototype. It replaces the original proposed API contract, whose planned ML-KEM/ML-DSA key flow and read-only filesystem status no longer match the code.

## Mount and filesystem

- `quantumvault-mount --init <vault_directory>` initializes a new vault. It refuses to overwrite an existing vault.
- `quantumvault-mount <vault_directory> <mountpoint>` prompts for a password, unlocks the vault, and mounts `EncryptedQuantumVaultFs` through `fuser`.
- The encrypted filesystem implements lookup, attributes, directory listing, open/create/read/write, flush/fsync/release, truncate, mkdir/rmdir, rename, and unlink.
- Dirty file contents are buffered in process memory and committed as encrypted whole-file snapshots. Shutdown checks the FUSE destroy callback and reports commit errors.

## Cryptography used by the mounted vault

- Argon2id derives password-based vault key material using parameters stored in `vault.qvvt`.
- HKDF-SHA-256 derives purpose-separated vault subkeys.
- New vaults use ML-KEM-768 encapsulation at initialization. Unlock decapsulates the persisted KEM ciphertext and HKDF-SHA-256 derives the DEK-wrapping key. Each file uses a distinct wrapped DEK and persistent nonce state.
- AES-256-GCM encrypts and authenticates manifest data, wrapped keys, directory metadata, and file chunks.
- ML-DSA-65 signs a domain-separated SHA-256 digest of each encrypted `.qvlt` record, with vault and file identity bound into the signed message. The backing store verifies the signature before decrypting.
- The manifest is authenticated and revision-checked. There is no external trusted rollback anchor.

Private ML-KEM and ML-DSA keys are protected by password-derived AES-256-GCM records. Existing vaults without these records remain available in explicitly legacy mode; `quantumvault keygen` enables PQC on an empty legacy vault. Migrating a non-empty legacy vault is not implemented, because every wrapped DEK must be transactionally rewrapped.

## Persistence and security boundaries

- File names and parent relationships are stored in the encrypted manifest; backing records use opaque IDs.
- Plaintext file contents are not staged in ordinary backing-store files.
- Nonce ranges are persisted before use. Nonce-state checksums are unkeyed and do not prevent a malicious backing-store writer from changing a counter and recomputing its checksum.
- Whole-file buffering means memory and commit cost scale with file size. A crash before a successful commit can lose dirty in-memory data.
- Full snapshot rollback protection, broad POSIX semantics, independent security review, and production certification are out of scope for this prototype.

## Validation status

Unit and regression tests cover the crypto/storage layers and encrypted filesystem logic. The website's default file workspace is a browser-only simulation and is not live mount telemetry. Linux FUSE mount/unmount/remount acceptance passed on Kali on 2026-12-17 using a fresh disposable vault; verification logs are preserved under /home/kali/quantumvault-release-audit-20261217T172231Z-202126.

## Local encryption lab HTTP API

`quantumvault-lab` is a separate local demonstration service. It defaults to `127.0.0.1:3001`; set `QUANTUMVAULT_LAB_BIND` to a specific trusted interface address only when another machine must connect. The Windows Vite development server proxies relative browser `/api` requests to the Kali endpoint `http://192.168.56.101:3001`, as configured in `frontend/vite.config.ts`. The health response reports liboqs algorithm availability, visible mount state, and `fuse_writes: "disabled"`. It does not make the lab API write through FUSE. The API has no authentication and should not be exposed to untrusted networks.

| Request | Behavior |
| --- | --- |
| `GET /api/health` | Returns service health, `pqc.mlkem768` / `pqc.mldsa65` liboqs availability, `mounted_vault` visibility, and `fuse_writes: "disabled"`. It does not make the lab API write through FUSE. |
| `POST /api/encrypt` | Accepts up to 16 MiB of raw file bytes. `X-Filename` is sanitized. Returns a temporary lab session ID and encryption metadata for the generated `.qvlt` file. |
| `POST /api/decrypt?session=<id>` | Authenticates and decrypts that lab session's encrypted file, then reports whether recovered bytes match the original. |
| `GET /api/download/qvlt?session=<id>` | Downloads the encrypted `.qvlt` output for the session. |
| `GET /api/download/recovered?session=<id>` | Downloads recovered plaintext after a successful matching decrypt. |
| `POST /api/cleanup?session=<id>` | Drops the session and removes its temporary files. |

The lab operations remain standalone AES-256-GCM demonstrations and do not currently perform ML-KEM or ML-DSA operations. The lab stores its temporary original, encrypted, and recovered files under a per-session directory in the operating system temporary directory; the in-memory session store holds the DEK. Session data is removed by the cleanup route or during orderly process shutdown. An abrupt termination can leave temporary files behind. This is a local presentation tool, has no authentication, and must not be exposed to an untrusted network or used with sensitive files.
