# QuantumVault Encrypted File Format

**Status:** Implemented layouts in sections 14–21 are authoritative. Fresh Linux-mounted acceptance passed on Kali on 2026-12-17.
**Format Version:** 1
**Encryption:** AES-256-GCM
**Nonce Size:** 96 bits
**Authentication Tag:** 128 bits

## 1. Purpose

This document describes the on-disk representation of encrypted QuantumVault file data.

The format supports independently authenticated chunks,
persistent key metadata, and recovery after crashes.

## 2. Cryptographic Design

Each file receives a unique 256-bit Data Encryption Key (DEK).

File contents are divided into chunks. Each chunk is encrypted
independently using AES-256-GCM.

Argon2id derives password-based material for vault unlock. HKDF-SHA-256
derives the manifest key and a DEK-wrapping key from the ML-KEM-768 shared
secret. AES-256-GCM encrypts and authenticates file chunks and key records.
ML-DSA-65 signs a domain-separated digest of each encrypted `.qvlt` record;
the signature is checked before AES-GCM decryption.

## 3. Nonce Construction

AES-GCM uses a 96-bit nonce:

- 32-bit random per-file nonce prefix.
- 64-bit monotonically increasing counter.

Nonce = file_nonce_prefix || counter

The same nonce must never be used more than once with the
same DEK.

Each file must have its own DEK. A new file must receive a
new DEK and a new nonce prefix.

## 4. Counter Allocation and Crash Recovery

The counter must be persistent and monotonically increasing.

Before encrypting data:

1. Reserve the next counter value or a range of counter values.
2. Persist the reservation durably.
3. Confirm the persistence operation succeeded.
4. Only then use the reserved counter values for encryption.

A crash may waste reserved counter values. Wasted values
must never be reused.

Counter state must survive process restarts and remounts.

If counter state is missing, corrupted, rolled back, or cannot
be trusted, encryption must fail closed. The implementation
must not reset the counter to zero.

Concurrent writers must not receive overlapping counter values.

The final implementation must define durable reservation,
atomicity, synchronization, and recovery behavior.

## 5. Associated Authenticated Data (AAD)

Every encrypted chunk must authenticate the following metadata:

- Vault ID
- File ID
- Format version
- Chunk index
- Plaintext length

AAD must use a deterministic, unambiguous binary encoding.

Changing any authenticated field must cause authentication
verification to fail.

## 6. Original Header Proposal (Superseded)

The original logical-header proposal below is superseded by the implemented `.qvlt` format in section 17. Wrapped DEK data is stored in the separate `.qvdk` record.

| Field | Size | Description |
|---|---:|---|
| Magic | 4 bytes | QVLT |
| Format version | 2 bytes | Version 1 |
| Vault ID | 16 bytes | Vault identifier |
| File ID | 16 bytes | File identifier |
| Nonce prefix | 4 bytes | Per-file random prefix |
| Wrapped DEK length | 4 bytes | Length of wrapped DEK |
| Wrapped DEK | Variable | DEK protected by vault key |

All integer fields must use a documented byte order.
The implementation must define and test that encoding before
the format is considered stable.

## 7. Original Chunk Proposal (Superseded)

Each chunk record contains:

| Field | Size | Description |
|---|---:|---|
| Chunk index | 8 bytes | Chunk sequence number |
| Nonce counter | 8 bytes | Counter used for nonce |
| Plaintext length | 4 bytes | Original chunk length |
| Ciphertext | Variable | Encrypted chunk bytes |
| GCM tag | 16 bytes | Authentication tag |

The nonce is reconstructed using the file nonce prefix and
the stored counter.

The exact chunk size, record framing, maximum lengths, and
byte order must be finalized during implementation.

## 8. Authentication and Decryption

For every chunk:

1. Validate the record structure and lengths.
2. Reconstruct the nonce.
3. Reconstruct AAD from trusted file and vault metadata.
4. Verify and decrypt using AES-256-GCM.
5. Return plaintext only after authentication succeeds.

Authentication failure must never return unauthenticated
plaintext.

Malformed, truncated, or unsupported records must be rejected.

## 9. Persistence Requirements

The implementation must persist enough information to recover:

- Vault identity and format version.
- File identity.
- Wrapped per-file DEK.
- Per-file nonce prefix.
- Durable nonce counter reservation state.
- Required manifest and integrity metadata.

The ML-KEM encapsulation ciphertext and password-protected private-key
material are persisted through the key manager. See section 21.

## 10. Security Requirements

- Never reuse an AES-GCM nonce with the same DEK.
- Never reset a counter after remount or restart.
- Never reuse a DEK for a different file.
- Authenticate all security-relevant chunk metadata.
- Reject authentication failures and malformed records.
- Never store plaintext file contents in the backing store.
- Never log passwords, private keys, shared secrets, or DEKs.

## 11. Original Implementation Gate (Superseded)

The original gate required writable FUSE operations to remain disabled until:

- The binary encoding is finalized.
- DEK wrapping and recovery work.
- Nonce allocation is durable and concurrency-safe.
- Crash recovery is implemented and tested.
- AES-GCM round-trip and tampering tests pass.
- Remount persistence tests pass.

This is an educational internship prototype and has not
been independently audited or certified for production use.

## 12. Rollback Protection Limitation

Durable counter persistence alone does not prevent rollback
of the complete backing store to an older snapshot.

If an attacker restores an older snapshot, previously
persisted counter state may also be restored.

A trusted external rollback anchor or equivalent
rollback-detection mechanism is required to detect this
condition reliably.

Until such a mechanism is implemented, the prototype must
document this limitation and must not claim protection
against full backing-store rollback.

If rollback is detected, or counter state cannot be trusted,
encrypted writes must fail closed.

## 13. Per-File DEK Wrapping

Each file has a unique 256-bit DEK.

The vault key hierarchy must derive a dedicated DEK-wrapping
key using HKDF-SHA-256 with a distinct, documented context
label. The wrapping key must be cryptographically separated
from other key purposes.

The DEK must be protected using AES-256-GCM.

The persisted wrapped-DEK record must contain:
- Wrapping format version.
- Wrapping nonce (96 bits).
- Wrapped DEK ciphertext.
- Authentication tag (128 bits).

The wrapping AAD must bind at least:
- Vault ID.
- File ID.
- Format version.
- Wrapping purpose identifier.

The wrapping nonce must never repeat with the same
DEK-wrapping key.

The implementation must define nonce generation, persistence,
and recovery for DEK wrapping before the format is finalized.

A wrapped DEK must be authenticated successfully before
it can be used for file encryption or decryption.

## 14. Protected Private-Key Record Format (`.qvpk`) [Implemented]

The protected private-key record stores post-quantum private keys (ML-KEM-768 or ML-DSA-65) encrypted under password-derived keys using AES-256-GCM.

### 14.1 Binary Layout

The record starts with a 55-byte fixed header followed by the variable-length ciphertext:

| Offset | Field | Type / Size | Description |
|---|---|---|---|
| `0..4` | Magic | 4 bytes (`ASCII`) | Fixed magic bytes: `QVPK` (`0x51 0x56 0x50 0x4B`) |
| `4..6` | Format Version | `u16` (big-endian) | Format version (currently `1`) |
| `6..22` | Vault ID | 16 bytes | Unique 128-bit vault identifier |
| `22..23` | Key Type | `u8` | `1` = `MlKemPrivateKey`, `2` = `MlDsaPrivateKey` |
| `23..39` | Argon2 Salt | 16 bytes | Fresh random salt for Argon2id key derivation |
| `39..51` | AES-GCM Nonce | 12 bytes | Fresh random 96-bit nonce |
| `51..55` | Ciphertext Length | `u32` (big-endian) | Byte length of following ciphertext (minimum 16) |
| `55..` | Ciphertext + Tag | Variable (`N` bytes) | AES-256-GCM ciphertext ending with 16-byte tag |

### 14.2 Associated Authenticated Data (AAD)

The AAD authenticated by AES-256-GCM is constructed as:

```text
AAD = "QuantumVault/protected-key/" || version (2 bytes BE) || vault_id (16 bytes) || key_type_label
```

Where `key_type_label` is:
- `b"ml-kem-768-private-key"` for ML-KEM-768
- `b"ml-dsa-65-private-key"` for ML-DSA-65

### 14.3 Integrity & Validation Rules

Parsers must strictly enforce:
1. Magic bytes must equal `QVPK`.
2. Format version must equal `1`.
3. Key type must be recognized (`1` or `2`).
4. Total byte size must not exceed `1,048,576` bytes (1 MiB).
5. Ciphertext length must be at least 16 bytes (to hold the GCM auth tag).
6. Exact length match: `total_length == 55 + ciphertext_length`.
7. Ciphertext or header truncation must immediately return an error without attempting decryption.
8. Decryption failure (authentication tag mismatch) must fail closed and return an authentication error.

## 15. Persistent Nonce State Record Format (`.qvnc`) [Implemented]

The persistent nonce allocator (`src/nonce/mod.rs`) stores monotonic 64-bit counter state and a 32-bit nonce prefix per key identity and domain in an 83-byte fixed-size binary record.

### 15.1 Binary Layout

| Offset | Field | Type / Size | Description |
|---|---|---|---|
| `0..4` | Magic | 4 bytes (`ASCII`) | Fixed magic bytes: `QVNC` (`0x51 0x56 0x4E 0x43`) |
| `4..6` | Format Version | `u16` (big-endian) | Format version (currently `1`) |
| `6..7` | Nonce Domain | `u8` | `1` = `DekWrapping`, `2` = `FileChunk` |
| `7..23` | Vault ID | 16 bytes | Unique 128-bit vault identifier |
| `23..39` | Key ID | 16 bytes | Key or file identifier bound to this counter |
| `39..43` | Nonce Prefix | 4 bytes | OS-generated random 32-bit prefix |
| `43..51` | Next Counter | `u64` (big-endian) | Next unallocated counter value (`0..=u64::MAX`) |
| `51..83` | Integrity Checksum | 32 bytes | SHA-256 digest over bytes `0..51` |

### 15.2 Allocation, Validation & Limitations

- **96-bit Nonce:** `nonce = nonce_prefix (4 bytes) || counter (8 bytes BE)`.
- **Validation:** Parsers enforce exact 83-byte length, `QVNC` magic, version `1`, valid domain (`1` or `2`), SHA-256 checksum match, and expected `vault_id`, `key_id`, and `domain`. Any mismatch fails closed.
- **Checksums vs. Tampering:** The SHA-256 digest detects accidental bit-flips and truncation; it is unkeyed and does not defend against an attacker with write access to the backing store or full-store snapshot rollback.

## 16. Wrapped DEK Record Format (`.qvdk`) [Implemented]

The wrapped DEK record (`src/dek/mod.rs`) stores a per-file 256-bit Data Encryption Key encrypted with AES-256-GCM under an HKDF-derived `KeyPurpose::DekWrapping` key using a nonce durably allocated from `NonceDomain::DekWrapping`.

### 16.1 Binary Layout

The record has a fixed 72-byte header followed by the 48-byte AES-256-GCM ciphertext + tag (120 bytes total for version 1):

| Offset | Field | Type / Size | Description |
|---|---|---|---|
| `0..4` | Magic | 4 bytes (`ASCII`) | Fixed magic bytes: `QVDK` (`0x51 0x56 0x44 0x4B`) |
| `4..6` | Format Version | `u16` (big-endian) | Format version (currently `1`) |
| `6..22` | Vault ID | 16 bytes | Non-zero 128-bit vault identifier |
| `22..38` | File ID | 16 bytes | Non-zero 128-bit file identifier |
| `38..54` | Wrapping Key ID | 16 bytes | Non-zero 128-bit wrapping key / nonce state identifier |
| `54..55` | Purpose | `u8` | `1` = `DekWrapping` |
| `55..56` | Algorithm | `u8` | `1` = `Aes256Gcm` |
| `56..68` | AES-GCM Nonce | 12 bytes | Durable 96-bit nonce from `NonceDomain::DekWrapping` |
| `68..72` | Ciphertext Length | `u32` (big-endian) | Byte length of following ciphertext + tag (`48`) |
| `72..120` | Ciphertext + Tag | 48 bytes | 32-byte encrypted DEK + 16-byte GCM authentication tag |

### 16.2 Associated Authenticated Data (AAD)

```text
AAD = "QuantumVault/wrapped-dek/" || version (2B BE) || vault_id (16B) || file_id (16B) || wrapping_key_id (16B) || "QuantumVault/v1/dek-wrapping/" || "aes-256-gcm"
```

### 16.3 Strict Validation Rules

1. Total record size must not exceed `1,024` bytes.
2. Magic must equal `QVDK` and version must equal `1`.
3. `vault_id`, `file_id`, and `wrapping_key_id` must all be non-zero.
4. `purpose` must equal `1` and `algorithm` must equal `1`.
5. `ciphertext_len` must equal `48` (32-byte DEK + 16-byte tag) and `total_length == 72 + ciphertext_len`.
6. Plaintext DEK bytes are never stored on disk; authentication failure returns an error without exposing key material.

## 17. Chunked Encrypted File Format (`.qvlt`) [Implemented]

The chunked file encryption module (`src/file_crypto/mod.rs`) encrypts and authenticates file contents in bounded chunks using AES-256-GCM under a per-file `DataEncryptionKey` and persistent nonces from `NonceAllocator` (`NonceDomain::FileChunk`).

### 17.1 File Header (50 bytes fixed)

All multi-byte integers are big-endian.

| Offset | Field | Type / Size | Description |
|---|---|---|---|
| `0..4` | Magic | 4 bytes (`ASCII`) | Fixed magic bytes: `QVLT` (`0x51 0x56 0x4C 0x54`) |
| `4..6` | Format Version | `u16` (BE) | Format version (currently `1`) |
| `6..22` | Vault ID | 16 bytes | Non-zero 128-bit vault identifier |
| `22..38` | File ID | 16 bytes | Non-zero 128-bit file identifier |
| `38..42` | Chunk Size | `u32` (BE) | Maximum plaintext bytes per chunk (`4096..=16,777,216`) |
| `42..50` | Chunk Count | `u64` (BE) | Total number of encrypted chunk records (`>= 1`; `1` for empty files) |

### 17.2 Chunk Record Layout (repeated `Chunk Count` times)

| Offset (relative) | Field | Type / Size | Description |
|---|---|---|---|
| `0..8` | Chunk Index | `u64` (BE) | 0-based sequential chunk index (`0..chunk_count - 1`) |
| `8..20` | Nonce | 12 bytes | 96-bit AES-GCM nonce allocated from `NonceDomain::FileChunk` bound to `dek.key_id()` |
| `20..24` | Ciphertext Length | `u32` (BE) | Byte length of ciphertext + tag (`16..=chunk_size + 16`; `16` only for empty-file chunk 0) |
| `24..24+L` | Ciphertext + Tag | `L` bytes | AES-256-GCM ciphertext followed by 16-byte GCM tag |

### 17.3 Associated Authenticated Data (AAD)

Every chunk authenticates:

```text
AAD = "QuantumVault/file-chunk/"
    || version (2B BE)
    || vault_id (16B)
    || file_id (16B)
    || chunk_size (4B BE)
    || chunk_index (8B BE)
    || plaintext_len (4B BE)
    || is_final (1B: 0x00 or 0x01)
```

### 17.4 Strict Parsing, Bounds & Recovery Rules

1. Magic must equal `QVLT`, version must equal `1`, and `vault_id`/`file_id` must be non-zero and match expected identities.
2. `chunk_size` must be within `[4096, 16_777_216]` bytes (4 KiB to 16 MiB).
3. `chunk_count` must be `>= 1`. Empty files are encoded with `chunk_count == 1`, `chunk_index == 0`, `plaintext_len == 0`, and `ciphertext_len == 16` (16-byte GCM tag authenticating header metadata and `is_final = true`).
4. Chunk indices must strictly match `0, 1, ..., chunk_count - 1` (rejecting missing, duplicated, or reordered chunks).
5. `ciphertext_len` must be within `[16, chunk_size + 16]` for a single-chunk empty file and `[17, chunk_size + 16]` for non-empty chunks using checked arithmetic; non-final chunks must have `plaintext_len == chunk_size`.
6. Each chunk is authenticated with AES-256-GCM before any plaintext bytes are written to the output stream or temporary file. Note that `decrypt_stream` writes to an arbitrary `Write` stream and cannot roll back earlier authenticated chunks if a later chunk fails.
7. `encrypt_file` and `decrypt_file` write to restrictive `0600` temporary files and atomically rename only on full success; any error cleans up temporary files without publishing partial output.

## 18. Vault Metadata (`.qvvt`) & Authenticated Manifest (`.qvmf`) [Implemented]

`src/vault/mod.rs` implements vault identity initialization, password-based Argon2id/HKDF-SHA-256 unlock, and AES-256-GCM authenticated manifest persistence. Encrypted FUSE reads/writes are connected through `EncryptedQuantumVaultFs`; fresh Linux mount/remount validation passed on Kali on 2026-12-17.

### 18.1 Vault Header Record (`vault.qvvt`, 50 bytes fixed)

| Offset | Field | Type / Size | Description |
|---|---|---|---|
| `0..4` | Magic | 4 bytes (`ASCII`) | `QVVT` (`0x51 0x56 0x56 0x54`) |
| `4..6` | Format Version | `u16` (BE) | Currently `1` |
| `6..22` | Vault ID | 16 bytes | Non-zero CSPRNG 128-bit vault identifier |
| `22..38` | Argon2id Salt | 16 bytes | Fresh random salt for `derive_password_key` |
| `38..42` | Argon2 Memory KiB | `u32` (BE) | `65536` (64 MiB) |
| `42..46` | Argon2 Iterations | `u32` (BE) | `3` |
| `46..50` | Argon2 Parallelism | `u32` (BE) | `1` |

### 18.2 Encrypted Manifest Record (`manifest.qvmf`)

**Header (58 bytes fixed, big-endian):**

| Offset | Field | Type / Size | Description |
|---|---|---|---|
| `0..4` | Magic | 4 bytes (`ASCII`) | `QVMF` (`0x51 0x56 0x4D 0x46`) |
| `4..6` | Format Version | `u16` (BE) | Currently `1` |
| `6..22` | Vault ID | 16 bytes | Non-zero 128-bit vault identifier |
| `22..38` | Record Salt | 16 bytes | Fresh random salt per save (derives per-save AEAD key via HKDF-SHA-256) |
| `38..50` | AES-GCM Nonce | 12 bytes | Fresh 96-bit nonce |
| `50..54` | Flags | `u32` (BE) | Reserved (`0`) |
| `54..58` | Ciphertext Length | `u32` (BE) | `>= 16`, total record `<= 16 MiB` |
| `58..` | Ciphertext + Tag | Variable | AES-256-GCM encrypted manifest payload + 16-byte tag |

**AAD:** `"QuantumVault/manifest/" || version (2B BE) || vault_id (16B) || record_salt (16B)`.

**Plaintext Manifest Payload:** `vault_id` (16B) || `revision` (`u64` BE) || `next_ino` (`u64` BE, `>= 2`) || `entry_count` (`u32` BE) || `[ino (u64 BE) || file_id (16B) || name_len (u16 BE) || utf8_name]`*.

## 19. Encrypted Backing-Store Directory Layout (`src/filesystem/backing_store.rs`) [Implemented]

Milestone 2 stores encrypted vault artifacts using opaque 32-character lowercase hex `file_id` filenames rather than user-supplied filenames:

- `vault.qvvt` — Vault header and Argon2id salt/parameters.
- `manifest.qvmf` (+ `manifest.qvmf.lock`) — Authenticated filename/inode/`file_id` manifest.
- `dek_wrapping.qvnc` (+ `dek_wrapping.qvnc.lock`) — Vault-wide `NonceDomain::DekWrapping` counter state.
- `<file_id_hex>.qvdk` — Wrapped per-file 256-bit DEK.
- `<file_id_hex>.qvnc` (+ `<file_id_hex>.qvnc.lock`) — Per-file `NonceDomain::FileChunk` counter state.
- `<file_id_hex>.qvlt` (+ `<file_id_hex>.qvlt.lock`) — Chunked AES-256-GCM encrypted file contents.

## 20. Hierarchical FUSE Directory Entries [Implemented]

`EncryptedQuantumVaultFs` persists hierarchy using the existing encrypted
manifest rather than creating plaintext directory names in the backing
directory. A manifest entry name encodes a version prefix (`qvfs1-`), node
kind (`d` or `f`), parent inode in decimal, and the UTF-8 child name as
lowercase hexadecimal bytes. The manifest record authenticates the mapping
from that internal name to the stable inode and opaque file ID. On unlock,
the filesystem decodes each mapping, validates parent directory references,
and rebuilds `(parent inode, child name) -> inode` lookup state.

Directory entries have the same opaque `.qvdk`, `.qvnc`, and `.qvlt`
records as files. The decrypted directory marker payload is 52 bytes:
`QVDIR1` (6 bytes), mode (u16 BE), uid (u32 BE), gid (u32 BE), followed by
three timestamps (atime, mtime, ctime), each encoded as seconds (u64 BE)
and nanoseconds (u32 BE) since the Unix epoch. The payload itself is
encrypted and authenticated as a `.qvlt` record. Regular-file POSIX
attributes are not persisted in the manifest and are reconstructed with
defaults after remount.

## 21. Post-quantum key state and file signatures [Implemented]

### 21.1 ML-KEM state (`mlkem_state.qvkm`)

The fixed-size record contains `QVK1`, a big-endian `u16` version (`1`),
the 16-byte vault ID, the 1184-byte ML-KEM-768 public key, and its 1088-byte
encapsulation ciphertext. The matching 2400-byte private key is persisted in
`mlkem_private_key.qvpk`, protected with password-derived AES-256-GCM. Unlock
decapsulates the ciphertext and derives the DEK-wrapping key with HKDF-SHA-256
using the vault ID as salt and the `DekWrapping` purpose label.

### 21.2 ML-DSA public and private keys

The 1952-byte verification key is stored in `mldsa_public.qvdp`. The matching
4032-byte signing key is stored in `mldsa_private_key.qvpk`, protected with a
separate password-derived key purpose and AES-256-GCM. New vaults create both
keypairs during initialization. Existing empty legacy vaults can add the key
records with `quantumvault keygen`; non-empty legacy vault migration is not
implemented.

### 21.3 Detached encrypted-file signature (`<file_id>.qvsg`)

The signature record is `QVSG`, a big-endian `u16` version (`1`), the 16-byte
vault ID, the 16-byte file ID, and a 3309-byte ML-DSA-65 signature. The signed
message is the domain string `QuantumVault/v1/ML-DSA-65/encrypted-file`,
followed by vault ID, file ID, and SHA-256 of the complete encrypted `.qvlt`
record. The digest is computed in bounded memory while streaming. Reads verify
this record before attempting decryption; missing, malformed, or invalid
signatures fail closed. A crash between replacing `.qvlt` and `.qvsg` can make
the file unavailable, but cannot cause unsigned plaintext to be returned.
