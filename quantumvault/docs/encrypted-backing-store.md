# Encrypted Backing Store and FUSE Integration

**Status:** `EncryptedQuantumVaultFs` is wired into the mount binary. Source-level regression tests cover persistence and encrypted file operations. Fresh mounted acceptance passed on Kali on 2026-12-17 with FUSE and liboqs.

## Backing records

`EncryptedBackingStore` maps authenticated manifest entries to opaque IDs. User names and parent inode relationships live inside the encrypted manifest. Regular-file records are:

- `<file_id_hex>.qvdk`: wrapped per-file DEK.
- `<file_id_hex>.qvnc`: persistent file-chunk nonce state.
- `<file_id_hex>.qvlt`: chunked AES-256-GCM ciphertext.
- `dek_wrapping.qvnc`: vault-wide DEK-wrapping nonce state.

Directory entries also have opaque DEK/nonce/ciphertext records. Their `.qvlt` plaintext is a fixed-size metadata marker, encrypted by the same backing-store path; the authenticated manifest entry encodes kind, parent inode, and UTF-8 name. Unlock reads and validates both the manifest and marker records before rebuilding inode/name relationships.

## Encryption, writes, and atomicity

- `create_file` registers a manifest entry, creates a unique DEK and nonce state, then writes an authenticated empty encrypted file. Failure paths attempt to remove the incomplete registration and records.
- `read_file` decrypts the complete record into a zeroizing secret buffer. The FUSE layer copies requested bytes only after full-file authentication succeeds.
- Each FUSE open authenticates and decrypts the file into a `SecretBytes` snapshot scoped to that open handle. Each FUSE read re-verifies the ML-DSA signature and checks that the encrypted-file and wrapped-DEK record digests still match the authenticated snapshot before returning a slice. Writes and truncates invalidate snapshots for that inode; release, filesystem shutdown, and handle drop zeroize them. This avoids repeating AES-GCM decryption for every kernel read request without returning data from changed backing records.
- FUSE `write` operations edit a per-inode in-memory dirty buffer. They handle partial offsets, zero-filled gaps, and append-at-current-EOF semantics. `flush`, `fsync`, `release`, and filesystem shutdown commit the complete current buffer.
- `write_file` writes ciphertext into a restrictive temporary file, syncs it, and atomically renames it over the previous record. A failed encryption/write before rename leaves the prior valid ciphertext in place. If the directory sync fails after rename, publication may already have happened; the commit result is ambiguous, so callers must treat it as an error and reconcile by reopening/authenticating the record. A failed commit leaves dirty plaintext in process memory for retry while the filesystem remains alive.
- The known chunk count is computed before writing, and a contiguous nonce range is durably reserved in one nonce-state update before encryption. Unused values are skipped after failure; no value is reused.
- Plaintext is not written to ordinary backing-store files. Pending writes and authenticated read snapshots consume memory proportional to dirty and open readable files. Applications should close files when finished; snapshots are zeroized when their handles are released.

The standalone public streaming encryption API still reserves nonces per chunk for compatibility. The backing-store whole-file replacement path uses the internal known-count reservation to avoid a durable counter update for every chunk.

## Directory and inode lifecycle

The filesystem has a fixed root inode and allocates persistent manifest inodes for files and directories. Directory keys encode the parent inode, node type, and UTF-8 name; the encrypted manifest stores those keys with the stable inode and file ID. On mount, parent/name indexes are rebuilt and invalid parent references, duplicate names, or invalid directory markers fail closed.

`mkdir` persists marker metadata and manifest mapping. `rename` updates the manifest mapping while retaining inode/file ID; directory marker timestamps are encrypted through the backing store. Rename to an occupied target and nonzero rename flags are rejected. `unlink` removes the mapping and defers ciphertext/DEK/nonce cleanup while file handles remain open. `rmdir` rejects linked children and removes an empty directory. Directory mode/uid/gid/timestamps survive remount; regular-file POSIX metadata does not.

## Mount and unlock

`quantumvault-mount --init <vault_directory>` explicitly initializes a vault and rejects an existing vault. `quantumvault-mount <vault_directory> <mountpoint>` prompts for a non-echoed password, unlocks the existing session, and mounts `EncryptedQuantumVaultFs`. On orderly FUSE session teardown, `destroy` commits all dirty buffers; `Drop` retries and zeroizes any remaining buffers, and the mount process checks the shared shutdown result before reporting success. Persistent commit failure produces a nonzero mount-process exit. The session keys are locked/zeroized during filesystem teardown. A Unix mount lock prevents simultaneous mounts of the same vault directory.

## Limitations and validation

- Full file buffers are used for writes and complete authentication; very large files can require substantial memory and expensive whole-file commits.
- A process crash before flush/fsync/release or orderly destroy can lose uncommitted dirty data. `SIGKILL`, power loss, and filesystem/device failure cannot be reported as clean shutdown.
- No external trusted anchor protects against restoring a complete older vault snapshot.
- Nonce metadata's SHA-256 checksum is unkeyed: it catches accidental corruption but an attacker with backing-store write access can alter a counter and recompute the checksum. Protect the backing directory against malicious writes; keyed nonce-state authentication and format migration remain open security work.
- POSIX operations beyond the implemented set are unsupported; metadata behavior is not fully POSIX-compatible.
- Linux FUSE build and fresh mount/remount acceptance passed on the configured Kali system on 2026-12-17. Windows alone cannot establish Linux integration correctness.
