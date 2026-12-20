//! Standalone encrypted backing-store adapter for QuantumVault.
//!
//! Bridges `VaultSession` (Milestone 1), `dek`, `nonce`, `file_crypto`, and
//! `storage` using opaque `file_id`-based backing-store filenames.
//!
//! # Security Boundaries
//!
//! - `EncryptedQuantumVaultFs` and the mount binary use this adapter for encrypted
//!   file persistence. Linux-mounted acceptance testing is still required.
//! - Plaintext is never written to temporary or staging files on disk; encryption
//!   streams from memory directly into `0o600` `.qvlt` temp files and decryption
//!   streams into `SecretBytes` in memory (zeroized on drop).
//! - Missing `.qvdk` or `.qvnc` records fail closed and are never silently recreated.
//! - Local persistence does NOT protect against full backing-store snapshot rollback.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Cursor, Read};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::dek::{DataEncryptionKey, DekError, generate_and_save_file_dek, load_and_unwrap_dek};
use crate::file_crypto::{
    DEFAULT_CHUNK_SIZE, FileCryptoError, QvltHeader, decrypt_stream,
    encrypt_stream_with_nonce_count,
};
use crate::key_manager::SecretBytes;
use crate::nonce::{AtomicFilePersistence, NonceAllocator, NonceDomain, NonceError};
use crate::storage;
use crate::vault::{FIRST_REGULAR_INO, ManifestEntry, VaultError, VaultPersistence, VaultSession};

pub const DEK_WRAPPING_NONCE_FILENAME: &str = "dek_wrapping.qvnc";

/// Plaintext that has passed complete signature and AEAD verification, paired
/// with the backing-record digests that identify the authenticated snapshot.
/// The plaintext is zeroized (and best-effort mlocked) when the open handle drops.
pub(crate) struct AuthenticatedFileSnapshot {
    pub(crate) plaintext: SecretBytes,
    encrypted_digest: [u8; 32],
    wrapped_dek_digest: [u8; 32],
}

/// Formats a 16-byte `file_id` into an opaque 32-character lowercase hex name.
pub fn file_id_hex(file_id: &[u8; 16]) -> String {
    file_id.iter().map(|b| format!("{b:02x}")).collect()
}

fn qvdk_filename(file_id: &[u8; 16]) -> String {
    format!("{}.qvdk", file_id_hex(file_id))
}

fn qvnc_filename(file_id: &[u8; 16]) -> String {
    format!("{}.qvnc", file_id_hex(file_id))
}

fn qvlt_filename(file_id: &[u8; 16]) -> String {
    format!("{}.qvlt", file_id_hex(file_id))
}

fn signature_filename(file_id: &[u8; 16]) -> String {
    format!("{}.qvsg", file_id_hex(file_id))
}

fn validate_non_zero_file_id(file_id: &[u8; 16]) -> Result<(), BackingStoreError> {
    if file_id.iter().all(|&b| b == 0) {
        return Err(BackingStoreError::InvalidFileId);
    }
    Ok(())
}

/// RAII exclusive advisory lock guard for per-file operations (`<file_id>.qvlt.lock`).
struct FileOpLockGuard {
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    _marker: (),
}

#[cfg(unix)]
impl Drop for FileOpLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` is an open file descriptor owned by this guard.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(unix)]
fn acquire_file_op_lock(directory: &Path, filename: &str) -> io::Result<FileOpLockGuard> {
    if !directory.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "vault directory does not exist",
        ));
    }
    let lock_path = directory.join(format!("{filename}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;

    loop {
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(FileOpLockGuard { file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(not(unix))]
fn acquire_file_op_lock(_directory: &Path, _filename: &str) -> io::Result<FileOpLockGuard> {
    Ok(FileOpLockGuard { _marker: () })
}

#[derive(Default)]
struct OpenHandleState {
    open_counts: HashMap<[u8; 16], usize>,
    pending_delete: HashSet<[u8; 16]>,
}

/// Encrypted backing-store adapter coordinating `.qvdk`, `.qvnc`, `.qvlt`, and `VaultSession`.
///
/// Tracks open handle reference counts so deleted files are unlinked from the
/// manifest immediately while their encrypted backing-store records remain alive
/// until the last open handle closes.
pub struct EncryptedBackingStore {
    vault_dir: PathBuf,
    handles: Mutex<OpenHandleState>,
}

impl EncryptedBackingStore {
    /// Creates an adapter bound to `vault_dir`.
    pub fn new(vault_dir: &Path) -> Result<Self, BackingStoreError> {
        if !vault_dir.is_dir() {
            return Err(BackingStoreError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "vault directory does not exist",
            )));
        }
        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            handles: Mutex::new(OpenHandleState::default()),
        })
    }

    /// Returns the vault backing directory path.
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Opens or initializes `dek_wrapping.qvnc`.
    ///
    /// Never silently recreates `dek_wrapping.qvnc` if files have already been
    /// registered in the vault (`next_ino > FIRST_REGULAR_INO`).
    fn open_or_init_dek_wrapping_allocator<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
    ) -> Result<NonceAllocator<AtomicFilePersistence>, BackingStoreError> {
        let vault_id = session.vault_id();
        let wrapping_key_id = session.dek_wrapping_key()?.key_id();
        let nonce_path = self.vault_dir.join(DEK_WRAPPING_NONCE_FILENAME);

        if nonce_path.exists() {
            Ok(NonceAllocator::open(
                &self.vault_dir,
                DEK_WRAPPING_NONCE_FILENAME,
                &vault_id,
                &wrapping_key_id,
                NonceDomain::DekWrapping,
            )?)
        } else {
            let manifest = session.manifest()?;
            if manifest.next_ino > FIRST_REGULAR_INO {
                return Err(BackingStoreError::Nonce(NonceError::MissingMetadata));
            }
            match NonceAllocator::init_new(
                &self.vault_dir,
                DEK_WRAPPING_NONCE_FILENAME,
                vault_id,
                wrapping_key_id,
                NonceDomain::DekWrapping,
            ) {
                Ok(alloc) => Ok(alloc),
                Err(NonceError::AlreadyExists) => Ok(NonceAllocator::open(
                    &self.vault_dir,
                    DEK_WRAPPING_NONCE_FILENAME,
                    &vault_id,
                    &wrapping_key_id,
                    NonceDomain::DekWrapping,
                )?),
                Err(err) => Err(BackingStoreError::Nonce(err)),
            }
        }
    }

    /// Resolves a filename to its immutable `file_id` using the authenticated manifest.
    pub fn resolve_file_id<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        name: &str,
    ) -> Result<[u8; 16], BackingStoreError> {
        let manifest = session.manifest()?;
        manifest
            .entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.file_id)
            .ok_or(BackingStoreError::FileNotFound)
    }

    /// Creates a brand-new encrypted file in the vault:
    /// 1. Registers `(name, ino, file_id)` in `VaultSession`.
    /// 2. Generates a fresh 256-bit DEK and wraps it atomically to `<file_id>.qvdk`.
    /// 3. Initializes persistent `<file_id>.qvnc` (`NonceDomain::FileChunk`).
    /// 4. Atomically writes an authenticated empty `<file_id>.qvlt` record.
    pub fn create_file<P: VaultPersistence>(
        &self,
        session: &mut VaultSession<P>,
        name: &str,
    ) -> Result<ManifestEntry, BackingStoreError> {
        let vault_id = session.vault_id();
        let wrapping_alloc = self.open_or_init_dek_wrapping_allocator(session)?;
        let entry = session.register_file(name)?;
        let file_id = entry.file_id;

        let init_result: Result<(), BackingStoreError> = (|| {
            let _lock = acquire_file_op_lock(&self.vault_dir, &qvlt_filename(&file_id))?;
            let wrapping_key = session.dek_wrapping_key()?;

            let (dek, _) = generate_and_save_file_dek(
                &self.vault_dir,
                &qvdk_filename(&file_id),
                wrapping_key,
                &wrapping_alloc,
                vault_id,
                file_id,
                wrapping_key.key_id(),
            )?;

            let chunk_alloc = NonceAllocator::init_new(
                &self.vault_dir,
                &qvnc_filename(&file_id),
                vault_id,
                dek.key_id(),
                NonceDomain::FileChunk,
            )?;

            encrypt_bytes_atomically(
                &self.vault_dir,
                &qvlt_filename(&file_id),
                &[],
                &dek,
                &chunk_alloc,
                vault_id,
                file_id,
            )?;

            if session.pqc_enabled() {
                write_file_signature(&self.vault_dir, file_id, vault_id, session)?;
            }

            Ok(())
        })();

        if let Err(err) = init_result {
            self.remove_backing_files(&file_id);
            let _ = session.remove_file(name);
            return Err(err);
        }

        Ok(entry)
    }

    /// Encrypts `plaintext` directly from memory into `<file_id>.qvlt` via atomic
    /// replacement, allocating fresh persistent nonces from `<file_id>.qvnc`.
    ///
    /// Never writes plaintext staging files to disk and never resets the nonce counter.
    pub fn write_file<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        file_id: [u8; 16],
        plaintext: &[u8],
    ) -> Result<QvltHeader, BackingStoreError> {
        validate_non_zero_file_id(&file_id)?;
        let wrapping_key = session.dek_wrapping_key()?;
        let vault_id = session.vault_id();

        let _lock = acquire_file_op_lock(&self.vault_dir, &qvlt_filename(&file_id))?;

        let dek = load_and_unwrap_dek(
            &self.vault_dir,
            &qvdk_filename(&file_id),
            wrapping_key,
            &vault_id,
            &file_id,
            &wrapping_key.key_id(),
        )?;

        let chunk_alloc = NonceAllocator::open(
            &self.vault_dir,
            &qvnc_filename(&file_id),
            &vault_id,
            &dek.key_id(),
            NonceDomain::FileChunk,
        )?;

        let header = encrypt_bytes_atomically(
            &self.vault_dir,
            &qvlt_filename(&file_id),
            plaintext,
            &dek,
            &chunk_alloc,
            vault_id,
            file_id,
        )?;
        if session.pqc_enabled() {
            write_file_signature(&self.vault_dir, file_id, vault_id, session)?;
        }
        Ok(header)
    }

    /// Resolves `name` via the manifest and writes `plaintext` atomically.
    pub fn write_file_by_name<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        name: &str,
        plaintext: &[u8],
    ) -> Result<QvltHeader, BackingStoreError> {
        let file_id = self.resolve_file_id(session, name)?;
        self.write_file(session, file_id, plaintext)
    }

    /// Loads and unwraps `<file_id>.qvdk`, decrypts `<file_id>.qvlt` entirely in memory,
    /// and returns authenticated plaintext wrapped in `SecretBytes` (zeroized on drop).
    pub fn read_file<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        file_id: [u8; 16],
    ) -> Result<SecretBytes, BackingStoreError> {
        validate_non_zero_file_id(&file_id)?;
        let wrapping_key = session.dek_wrapping_key()?;
        let vault_id = session.vault_id();

        let _lock = acquire_file_op_lock(&self.vault_dir, &qvlt_filename(&file_id))?;

        if session.pqc_enabled() {
            verify_file_signature(&self.vault_dir, file_id, session.vault_id(), session)?;
        }

        let dek = load_and_unwrap_dek(
            &self.vault_dir,
            &qvdk_filename(&file_id),
            wrapping_key,
            &vault_id,
            &file_id,
            &wrapping_key.key_id(),
        )?;

        let qvlt_path = self.vault_dir.join(qvlt_filename(&file_id));
        let file = File::open(&qvlt_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                BackingStoreError::MissingEncryptedFile
            } else {
                BackingStoreError::Io(err)
            }
        })?;
        let mut reader = BufReader::new(file);

        let mut plaintext = Vec::new();
        if let Err(err) = decrypt_stream(&mut reader, &mut plaintext, &dek, &vault_id, &file_id) {
            plaintext.zeroize();
            return Err(BackingStoreError::FileCrypto(err));
        }

        Ok(SecretBytes::new(plaintext))
    }

    /// Authenticates and decrypts a whole file while capturing the backing
    /// record identity for safe reuse by the FUSE open-handle cache.
    pub(crate) fn read_file_snapshot<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        file_id: [u8; 16],
    ) -> Result<AuthenticatedFileSnapshot, BackingStoreError> {
        validate_non_zero_file_id(&file_id)?;
        let wrapping_key = session.dek_wrapping_key()?;
        let vault_id = session.vault_id();
        let _lock = acquire_file_op_lock(&self.vault_dir, &qvlt_filename(&file_id))?;

        let qvlt_path = self.vault_dir.join(qvlt_filename(&file_id));
        let encrypted_digest = if session.pqc_enabled() {
            verify_file_signature(&self.vault_dir, file_id, vault_id, session)?
        } else {
            digest_encrypted_file(&qvlt_path).map_err(|error| match error {
                BackingStoreError::Io(io_error) if io_error.kind() == io::ErrorKind::NotFound => {
                    BackingStoreError::MissingEncryptedFile
                }
                other => other,
            })?
        };
        let wrapped_dek_record = fs::read(self.vault_dir.join(qvdk_filename(&file_id)))?;
        let wrapped_dek_digest = Sha256::digest(&wrapped_dek_record).into();

        let dek = load_and_unwrap_dek(
            &self.vault_dir,
            &qvdk_filename(&file_id),
            wrapping_key,
            &vault_id,
            &file_id,
            &wrapping_key.key_id(),
        )?;
        let file = File::open(&qvlt_path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                BackingStoreError::MissingEncryptedFile
            } else {
                BackingStoreError::Io(error)
            }
        })?;
        let mut plaintext = Vec::new();
        if let Err(error) = decrypt_stream(
            &mut BufReader::new(file),
            &mut plaintext,
            &dek,
            &vault_id,
            &file_id,
        ) {
            plaintext.zeroize();
            return Err(BackingStoreError::FileCrypto(error));
        }

        Ok(AuthenticatedFileSnapshot {
            plaintext: SecretBytes::new(plaintext),
            encrypted_digest,
            wrapped_dek_digest,
        })
    }

    /// Rechecks the signature and backing-record identity before a cached
    /// authenticated plaintext slice is returned to a FUSE caller.
    pub(crate) fn validate_file_snapshot<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        file_id: [u8; 16],
        snapshot: &AuthenticatedFileSnapshot,
    ) -> Result<(), BackingStoreError> {
        validate_non_zero_file_id(&file_id)?;
        let _lock = acquire_file_op_lock(&self.vault_dir, &qvlt_filename(&file_id))?;
        let vault_id = session.vault_id();
        let qvlt_path = self.vault_dir.join(qvlt_filename(&file_id));
        let current_encrypted_digest = if session.pqc_enabled() {
            verify_file_signature(&self.vault_dir, file_id, vault_id, session)?
        } else {
            digest_encrypted_file(&qvlt_path)?
        };
        if current_encrypted_digest != snapshot.encrypted_digest {
            return Err(BackingStoreError::FileChanged);
        }
        let current_wrapped_dek = fs::read(self.vault_dir.join(qvdk_filename(&file_id)))?;
        let current_wrapped_dek_digest: [u8; 32] = Sha256::digest(&current_wrapped_dek).into();
        if current_wrapped_dek_digest != snapshot.wrapped_dek_digest {
            return Err(BackingStoreError::FileChanged);
        }
        Ok(())
    }

    /// Resolves `name` via the manifest and reads its authenticated plaintext into `SecretBytes`.
    pub fn read_file_by_name<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        name: &str,
    ) -> Result<SecretBytes, BackingStoreError> {
        let file_id = self.resolve_file_id(session, name)?;
        self.read_file(session, file_id)
    }

    /// Registers an open handle for `name`, preventing backing-store deletion until closed.
    pub fn open_file<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        name: &str,
    ) -> Result<ManifestEntry, BackingStoreError> {
        let manifest = session.manifest()?;
        let entry = manifest
            .entries
            .iter()
            .find(|e| e.name == name)
            .cloned()
            .ok_or(BackingStoreError::FileNotFound)?;

        let mut guard = self
            .handles
            .lock()
            .map_err(|_| BackingStoreError::LockPoisoned)?;
        *guard.open_counts.entry(entry.file_id).or_insert(0) += 1;
        Ok(entry)
    }

    /// Releases an open handle for `file_id`. If the file was deleted while open and
    /// this was the last handle, cleans up its backing-store records.
    pub fn close_file(&self, file_id: [u8; 16]) -> Result<(), BackingStoreError> {
        validate_non_zero_file_id(&file_id)?;

        let should_delete = {
            let mut guard = self
                .handles
                .lock()
                .map_err(|_| BackingStoreError::LockPoisoned)?;
            let Some(count) = guard.open_counts.get_mut(&file_id) else {
                return Err(BackingStoreError::InvalidHandle);
            };
            if *count > 1 {
                *count -= 1;
                false
            } else {
                guard.open_counts.remove(&file_id);
                guard.pending_delete.remove(&file_id)
            }
        };

        if should_delete {
            let _lock = acquire_file_op_lock(&self.vault_dir, &qvlt_filename(&file_id))?;
            self.remove_backing_files(&file_id);
        }

        Ok(())
    }

    /// Unlinks `name` from the persistent manifest.
    ///
    /// If no open handles reference its `file_id`, removes `.qvlt`, `.qvdk`, `.qvnc`,
    /// and lock files immediately; otherwise defers cleanup until `close_file`.
    pub fn delete_file<P: VaultPersistence>(
        &self,
        session: &mut VaultSession<P>,
        name: &str,
    ) -> Result<(), BackingStoreError> {
        let removed = session.remove_file(name)?;
        let file_id = removed.file_id;

        let delete_now = {
            let mut guard = self
                .handles
                .lock()
                .map_err(|_| BackingStoreError::LockPoisoned)?;
            if guard.open_counts.get(&file_id).copied().unwrap_or(0) > 0 {
                guard.pending_delete.insert(file_id);
                false
            } else {
                true
            }
        };

        if delete_now {
            let _lock = acquire_file_op_lock(&self.vault_dir, &qvlt_filename(&file_id))?;
            self.remove_backing_files(&file_id);
        }

        Ok(())
    }

    /// Inspects the persisted `next_counter` of `<file_id>.qvnc` (for diagnostics/tests).
    pub fn file_nonce_counter<P: VaultPersistence>(
        &self,
        session: &VaultSession<P>,
        file_id: [u8; 16],
    ) -> Result<u64, BackingStoreError> {
        validate_non_zero_file_id(&file_id)?;
        let wrapping_key = session.dek_wrapping_key()?;
        let vault_id = session.vault_id();
        let dek = load_and_unwrap_dek(
            &self.vault_dir,
            &qvdk_filename(&file_id),
            wrapping_key,
            &vault_id,
            &file_id,
            &wrapping_key.key_id(),
        )?;
        let alloc = NonceAllocator::open(
            &self.vault_dir,
            &qvnc_filename(&file_id),
            &vault_id,
            &dek.key_id(),
            NonceDomain::FileChunk,
        )?;
        Ok(alloc.next_counter()?)
    }

    fn remove_backing_files(&self, file_id: &[u8; 16]) {
        let qvlt = qvlt_filename(file_id);
        let qvnc = qvnc_filename(file_id);
        let qvdk = qvdk_filename(file_id);
        let qvsg = signature_filename(file_id);
        let _ = fs::remove_file(self.vault_dir.join(&qvlt));
        let _ = fs::remove_file(self.vault_dir.join(&qvsg));
        let _ = fs::remove_file(self.vault_dir.join(&qvdk));
        let _ = fs::remove_file(self.vault_dir.join(&qvnc));
        let _ = fs::remove_file(self.vault_dir.join(format!("{qvnc}.lock")));
        let _ = fs::remove_file(self.vault_dir.join(format!("{qvlt}.lock")));
    }
}

const SIGNATURE_MAGIC: &[u8; 4] = b"QVSG";
const SIGNATURE_HEADER_LEN: usize = 4 + 2 + 16 + 16;

fn signature_message(
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    ciphertext_digest: &[u8; 32],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(32 + 16 + 16 + 32);
    message.extend_from_slice(b"QuantumVault/v1/ML-DSA-65/encrypted-file");
    message.extend_from_slice(vault_id);
    message.extend_from_slice(file_id);
    message.extend_from_slice(ciphertext_digest);
    message
}

fn digest_encrypted_file(path: &Path) -> Result<[u8; 32], BackingStoreError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hasher.finalize().into())
}

fn write_file_signature<P: VaultPersistence>(
    vault_dir: &Path,
    file_id: [u8; 16],
    vault_id: [u8; 16],
    session: &VaultSession<P>,
) -> Result<(), BackingStoreError> {
    let digest = digest_encrypted_file(&vault_dir.join(qvlt_filename(&file_id)))?;
    let message = signature_message(&vault_id, &file_id, &digest);
    let signature = crate::crypto::mldsa65_sign(&message, session.mldsa_private_key()?)
        .map_err(|error| BackingStoreError::Signature(error.to_owned()))?;
    if signature.len() != crate::crypto::MLDSA65_SIGNATURE_LEN {
        return Err(BackingStoreError::Signature(
            "unexpected ML-DSA signature size".to_owned(),
        ));
    }
    let mut record = Vec::with_capacity(SIGNATURE_HEADER_LEN + signature.len());
    record.extend_from_slice(SIGNATURE_MAGIC);
    record.extend_from_slice(&1_u16.to_be_bytes());
    record.extend_from_slice(&vault_id);
    record.extend_from_slice(&file_id);
    record.extend_from_slice(&signature);
    storage::atomic_write(vault_dir, &signature_filename(&file_id), &record)?;
    Ok(())
}

fn verify_file_signature<P: VaultPersistence>(
    vault_dir: &Path,
    file_id: [u8; 16],
    vault_id: [u8; 16],
    session: &VaultSession<P>,
) -> Result<[u8; 32], BackingStoreError> {
    let record = fs::read(vault_dir.join(signature_filename(&file_id))).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            BackingStoreError::Signature("signature record is missing".to_owned())
        } else {
            BackingStoreError::Io(error)
        }
    })?;
    let expected_len = SIGNATURE_HEADER_LEN + crate::crypto::MLDSA65_SIGNATURE_LEN;
    if record.len() != expected_len
        || &record[..4] != SIGNATURE_MAGIC
        || u16::from_be_bytes([record[4], record[5]]) != 1
        || record[6..22] != vault_id
        || record[22..38] != file_id
    {
        return Err(BackingStoreError::Signature(
            "invalid signature record metadata".to_owned(),
        ));
    }
    let digest = digest_encrypted_file(&vault_dir.join(qvlt_filename(&file_id)))?;
    let message = signature_message(&vault_id, &file_id, &digest);
    crate::crypto::mldsa65_verify(
        &message,
        &record[SIGNATURE_HEADER_LEN..],
        session.mldsa_public_key()?,
    )
    .map_err(|error| BackingStoreError::Signature(error.to_owned()))?;
    Ok(digest)
}

/// Streams `plaintext` from memory into a `0o600` temp file via `encrypt_stream`,
/// syncs it, and atomically renames it to `vault_dir/filename`.
fn encrypt_bytes_atomically(
    vault_dir: &Path,
    filename: &str,
    plaintext: &[u8],
    dek: &DataEncryptionKey,
    chunk_alloc: &NonceAllocator<AtomicFilePersistence>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
) -> Result<QvltHeader, BackingStoreError> {
    storage::validate_filename(filename).map_err(BackingStoreError::Io)?;
    let chunk_count = plaintext.len().div_ceil(DEFAULT_CHUNK_SIZE as usize).max(1);
    let nonce_count = u64::try_from(chunk_count)
        .map_err(|_| BackingStoreError::Io(io::Error::from(io::ErrorKind::FileTooLarge)))?;
    let (temp_path, mut temp_file) = storage::create_temp_file(vault_dir)?;

    let write_res = (|| -> Result<QvltHeader, BackingStoreError> {
        let mut reader = Cursor::new(plaintext);
        let header = encrypt_stream_with_nonce_count(
            &mut reader,
            &mut temp_file,
            dek,
            chunk_alloc,
            vault_id,
            file_id,
            DEFAULT_CHUNK_SIZE,
            nonce_count,
        )?;
        temp_file.sync_all()?;
        drop(temp_file);

        let destination = vault_dir.join(filename);
        fs::rename(&temp_path, &destination)?;
        File::open(vault_dir)?.sync_all()?;
        Ok(header)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    write_res
}

/// Errors returned by `EncryptedBackingStore`.
#[derive(Debug)]
pub enum BackingStoreError {
    InvalidFileId,
    FileNotFound,
    InvalidHandle,
    MissingEncryptedFile,
    LockPoisoned,
    Vault(VaultError),
    Dek(DekError),
    Nonce(NonceError),
    FileCrypto(FileCryptoError),
    Signature(String),
    FileChanged,
    Io(io::Error),
}

impl From<VaultError> for BackingStoreError {
    fn from(err: VaultError) -> Self {
        Self::Vault(err)
    }
}

impl From<DekError> for BackingStoreError {
    fn from(err: DekError) -> Self {
        Self::Dek(err)
    }
}

impl From<NonceError> for BackingStoreError {
    fn from(err: NonceError) -> Self {
        Self::Nonce(err)
    }
}

impl From<FileCryptoError> for BackingStoreError {
    fn from(err: FileCryptoError) -> Self {
        Self::FileCrypto(err)
    }
}

impl From<io::Error> for BackingStoreError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl fmt::Display for BackingStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFileId => write!(f, "invalid zero file ID"),
            Self::FileNotFound => write!(f, "file not found in vault manifest"),
            Self::InvalidHandle => write!(f, "invalid or already-closed file handle"),
            Self::MissingEncryptedFile => write!(f, "encrypted .qvlt backing file is missing"),
            Self::LockPoisoned => write!(f, "backing-store handle lock poisoned"),
            Self::Vault(e) => write!(f, "vault error: {e}"),
            Self::Dek(e) => write!(f, "DEK error: {e}"),
            Self::Nonce(e) => write!(f, "nonce error: {e}"),
            Self::FileCrypto(e) => write!(f, "file crypto error: {e}"),
            Self::Signature(e) => write!(f, "file signature error: {e}"),
            Self::FileChanged => write!(f, "encrypted backing record changed after authentication"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl Error for BackingStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Vault(e) => Some(e),
            Self::Dek(e) => Some(e),
            Self::Nonce(e) => Some(e),
            Self::FileCrypto(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_crypto::{QVLT_CHUNK_HEADER_SIZE, QVLT_HEADER_SIZE};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "quantumvault-backing-store-test-{}-{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn create_encrypt_reload_and_decrypt_round_trip() {
        let dir = temp_dir();
        let password = b"backing-store-pass";
        let mut session = VaultSession::init(&dir, password).unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();

        let entry = store.create_file(&mut session, "notes.txt").unwrap();
        let secret_text = b"TOP_SECRET_QUANTUMVAULT_BACKING_STORE_PAYLOAD";
        let hdr = store
            .write_file_by_name(&session, "notes.txt", secret_text)
            .unwrap();
        assert_eq!(hdr.chunk_count, 1);

        // Confirm opaque file_id-based filenames are used, never user filename
        assert!(!dir.join("notes.txt").exists());
        assert!(dir.join(qvdk_filename(&entry.file_id)).exists());
        assert!(dir.join(qvnc_filename(&entry.file_id)).exists());
        assert!(dir.join(qvlt_filename(&entry.file_id)).exists());
        assert!(dir.join(signature_filename(&entry.file_id)).exists());

        // Confirm plaintext never appears in any backing-store file
        for file_entry in fs::read_dir(&dir).unwrap() {
            let path = file_entry.unwrap().path();
            if path.is_file() {
                let bytes = fs::read(&path).unwrap();
                assert!(
                    !contains_subslice(&bytes, secret_text),
                    "plaintext leaked in {}",
                    path.display()
                );
                assert!(!contains_subslice(&bytes, b"notes.txt"));
            }
        }

        // Reload vault session & backing store after simulated restart
        drop(session);
        drop(store);
        let reloaded_session = VaultSession::unlock(&dir, password).unwrap();
        let reloaded_store = EncryptedBackingStore::new(&dir).unwrap();
        let recovered = reloaded_store
            .read_file_by_name(&reloaded_session, "notes.txt")
            .unwrap();
        assert_eq!(recovered.expose(), secret_text);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_file_preserves_monotonic_nonce_counter() {
        let dir = temp_dir();
        let password = b"monotonic-pass";
        let mut session = VaultSession::init(&dir, password).unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();

        let entry = store.create_file(&mut session, "doc.bin").unwrap();
        // Initial empty .qvlt consumes 1 nonce (counter = 1)
        assert_eq!(
            store.file_nonce_counter(&session, entry.file_id).unwrap(),
            1
        );

        store.write_file(&session, entry.file_id, b"v1").unwrap();
        assert_eq!(
            store.file_nonce_counter(&session, entry.file_id).unwrap(),
            2
        );

        // 2-chunk update consumes 2 more nonces (counter = 4)
        let two_chunks = vec![0x5A_u8; (DEFAULT_CHUNK_SIZE as usize) + 100];
        store
            .write_file(&session, entry.file_id, &two_chunks)
            .unwrap();
        assert_eq!(
            store.file_nonce_counter(&session, entry.file_id).unwrap(),
            4
        );

        let recovered = store.read_file(&session, entry.file_id).unwrap();
        assert_eq!(recovered.expose(), two_chunks.as_slice());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"tamper-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();

        let entry = store.create_file(&mut session, "secret.txt").unwrap();
        store
            .write_file(&session, entry.file_id, b"authentic payload")
            .unwrap();

        let qvlt_path = dir.join(qvlt_filename(&entry.file_id));
        let mut bytes = fs::read(&qvlt_path).unwrap();
        bytes[QVLT_HEADER_SIZE + QVLT_CHUNK_HEADER_SIZE] ^= 0x01;
        fs::write(&qvlt_path, &bytes).unwrap();

        let err = store.read_file(&session, entry.file_id).unwrap_err();
        assert!(matches!(err, BackingStoreError::Signature(_)));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn modified_signature_is_rejected_before_plaintext_is_returned() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"tampered-signature-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let entry = store.create_file(&mut session, "signed.txt").unwrap();
        store
            .write_file(&session, entry.file_id, b"signature guarded payload")
            .unwrap();

        let signature_path = dir.join(signature_filename(&entry.file_id));
        let mut signature = fs::read(&signature_path).unwrap();
        *signature.last_mut().unwrap() ^= 0x01;
        fs::write(&signature_path, signature).unwrap();

        let err = store.read_file(&session, entry.file_id).unwrap_err();
        assert!(matches!(err, BackingStoreError::Signature(_)));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn authenticated_snapshot_rechecks_signature_before_cached_plaintext() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"snapshot-signature-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let entry = store.create_file(&mut session, "cached.txt").unwrap();
        store
            .write_file(&session, entry.file_id, b"authenticated cache")
            .unwrap();
        let snapshot = store.read_file_snapshot(&session, entry.file_id).unwrap();
        assert_eq!(snapshot.plaintext.expose(), b"authenticated cache");
        store
            .validate_file_snapshot(&session, entry.file_id, &snapshot)
            .unwrap();

        let signature_path = dir.join(signature_filename(&entry.file_id));
        let mut signature = fs::read(&signature_path).unwrap();
        *signature.last_mut().unwrap() ^= 0x01;
        fs::write(&signature_path, signature).unwrap();
        let error = store
            .validate_file_snapshot(&session, entry.file_id, &snapshot)
            .unwrap_err();
        assert!(matches!(error, BackingStoreError::Signature(_)));

        drop(snapshot);
        drop(store);
        drop(session);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn authenticated_snapshot_rejects_changed_wrapped_dek() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"snapshot-dek-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let entry = store.create_file(&mut session, "cached.txt").unwrap();
        store
            .write_file(&session, entry.file_id, b"authenticated cache")
            .unwrap();
        let snapshot = store.read_file_snapshot(&session, entry.file_id).unwrap();

        let dek_path = dir.join(qvdk_filename(&entry.file_id));
        let mut wrapped_dek = fs::read(&dek_path).unwrap();
        *wrapped_dek.last_mut().unwrap() ^= 0x01;
        fs::write(&dek_path, wrapped_dek).unwrap();
        assert!(matches!(
            store.validate_file_snapshot(&session, entry.file_id, &snapshot),
            Err(BackingStoreError::FileChanged)
        ));

        drop(snapshot);
        drop(store);
        drop(session);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_dek_and_missing_nonce_fail_closed() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"missing-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();

        let entry = store.create_file(&mut session, "f1.txt").unwrap();
        store.write_file(&session, entry.file_id, b"hello").unwrap();

        // Missing .qvnc fails closed on write (and is never recreated)
        let qvnc_path = dir.join(qvnc_filename(&entry.file_id));
        let qvnc_backup = fs::read(&qvnc_path).unwrap();
        fs::remove_file(&qvnc_path).unwrap();
        let err = store
            .write_file(&session, entry.file_id, b"new")
            .unwrap_err();
        assert!(matches!(
            err,
            BackingStoreError::Nonce(NonceError::MissingMetadata)
        ));
        assert!(!qvnc_path.exists());
        fs::write(&qvnc_path, qvnc_backup).unwrap();

        // Missing .qvdk fails closed on read and write (and is never recreated)
        let qvdk_path = dir.join(qvdk_filename(&entry.file_id));
        fs::remove_file(&qvdk_path).unwrap();
        assert!(matches!(
            store.read_file(&session, entry.file_id),
            Err(BackingStoreError::Dek(DekError::MissingRecord))
        ));
        assert!(matches!(
            store.write_file(&session, entry.file_id, b"new"),
            Err(BackingStoreError::Dek(DekError::MissingRecord))
        ));
        assert!(!qvdk_path.exists());

        // Missing dek_wrapping.qvnc when next_ino > FIRST_REGULAR_INO fails closed
        fs::remove_file(dir.join(DEK_WRAPPING_NONCE_FILENAME)).unwrap();
        let err = store.create_file(&mut session, "f2.txt").unwrap_err();
        assert!(matches!(
            err,
            BackingStoreError::Nonce(NonceError::MissingMetadata)
        ));
        assert!(!dir.join(DEK_WRAPPING_NONCE_FILENAME).exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrong_file_id_or_vault_id_fails_closed() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"id-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();

        let entry = store.create_file(&mut session, "a.txt").unwrap();
        let wrong_file_id = [0x99; 16];
        let wrong_file_error = store.read_file(&session, wrong_file_id).unwrap_err();
        assert!(
            matches!(
                &wrong_file_error,
                BackingStoreError::Signature(message) if message == "signature record is missing"
            ),
            "wrong file ID should fail closed during signature verification; got {wrong_file_error:?}"
        );

        // Different vault cannot verify A's signature or read A's file.
        let dir2 = temp_dir();
        let session2 = VaultSession::init(&dir2, b"other-vault-pass").unwrap();
        let wrong_vault_error = store.read_file(&session2, entry.file_id).unwrap_err();
        assert!(
            matches!(
                &wrong_vault_error,
                BackingStoreError::Signature(message) if message == "invalid signature record metadata"
            ),
            "wrong vault ID should fail closed during signature verification; got {wrong_vault_error:?}"
        );

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn failed_write_preserves_previous_valid_encrypted_record() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"preserve-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();

        let entry = store.create_file(&mut session, "important.txt").unwrap();
        store
            .write_file(&session, entry.file_id, b"valid-v1-data")
            .unwrap();
        let qvlt_before = fs::read(dir.join(qvlt_filename(&entry.file_id))).unwrap();

        // Corrupt .qvnc so the next write fails during nonce allocation
        fs::write(dir.join(qvnc_filename(&entry.file_id)), b"CORRUPTED").unwrap();
        assert!(
            store
                .write_file(&session, entry.file_id, b"should-fail")
                .is_err()
        );

        // Previous valid .qvlt record is completely untouched and still readable
        assert_eq!(
            fs::read(dir.join(qvlt_filename(&entry.file_id))).unwrap(),
            qvlt_before
        );
        let recovered = store.read_file(&session, entry.file_id).unwrap();
        assert_eq!(recovered.expose(), b"valid-v1-data");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_updates_never_reuse_nonces_or_corrupt_file() {
        let dir = temp_dir();
        let password = b"concurrent-write-pass";
        let mut session = VaultSession::init(&dir, password).unwrap();
        let store = Arc::new(EncryptedBackingStore::new(&dir).unwrap());

        let entry = store.create_file(&mut session, "shared.txt").unwrap();
        let file_id = entry.file_id;
        drop(session);

        let mut handles = Vec::new();
        for t in 0..4 {
            let d = dir.clone();
            let s = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                let unlocked = VaultSession::unlock(&d, password).unwrap();
                for iter in 0..5 {
                    let payload = format!("thread-{t}-iter-{iter}").into_bytes();
                    s.write_file(&unlocked, file_id, &payload).unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let final_session = VaultSession::unlock(&dir, password).unwrap();
        // 1 initial empty + 20 updates = 21 nonces consumed without reuse
        assert_eq!(
            store.file_nonce_counter(&final_session, file_id).unwrap(),
            21
        );
        let recovered = store.read_file(&final_session, file_id).unwrap();
        assert!(
            std::str::from_utf8(recovered.expose())
                .unwrap()
                .starts_with("thread-")
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_and_large_files_and_open_handle_deletion_work() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"large-pass").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();

        // Empty file
        let empty_entry = store.create_file(&mut session, "empty.txt").unwrap();
        assert_eq!(
            store
                .read_file(&session, empty_entry.file_id)
                .unwrap()
                .expose(),
            b""
        );

        // Large multi-chunk file (~300 KiB = 5 chunks at DEFAULT_CHUNK_SIZE)
        let large_entry = store.create_file(&mut session, "large.bin").unwrap();
        let large_data: Vec<u8> = (0..(DEFAULT_CHUNK_SIZE as usize * 4 + 12_345))
            .map(|i| (i & 0xFF) as u8)
            .collect();
        let hdr = store
            .write_file(&session, large_entry.file_id, &large_data)
            .unwrap();
        assert_eq!(hdr.chunk_count, 5);
        assert_eq!(
            store
                .read_file(&session, large_entry.file_id)
                .unwrap()
                .expose(),
            large_data.as_slice()
        );

        // Open handle keeps backing-store files alive across delete_file until close_file
        let opened = store.open_file(&session, "large.bin").unwrap();
        store.delete_file(&mut session, "large.bin").unwrap();
        assert!(matches!(
            store.resolve_file_id(&session, "large.bin"),
            Err(BackingStoreError::FileNotFound)
        ));
        assert!(dir.join(qvlt_filename(&opened.file_id)).exists());
        assert_eq!(
            store.read_file(&session, opened.file_id).unwrap().expose(),
            large_data.as_slice()
        );

        store.close_file(opened.file_id).unwrap();
        assert!(!dir.join(qvlt_filename(&opened.file_id)).exists());
        assert!(!dir.join(qvdk_filename(&opened.file_id)).exists());
        assert!(!dir.join(qvnc_filename(&opened.file_id)).exists());

        fs::remove_dir_all(&dir).unwrap();
    }
}
