//! Vault initialization, password-based unlock, locking, and authenticated
//! persistent manifest management (`.qvvt` and `.qvmf`).
//!
//! # Security Boundaries
//!
//! - Vault identity, Argon2id/HKDF-SHA-256 unlock, and authenticated manifest
//!   persistence are used by the encrypted FUSE mount. Linux mount acceptance
//!   testing remains pending.
//! - Secret keys (`vault_master`, `manifest_key`, `DekWrappingKey`) are held in
//!   `SecretBytes` in memory while unlocked and zeroized on `lock()` or drop.
//! - Local `.qvvt` / `.qvmf` persistence does NOT protect against full
//!   backing-store snapshot rollback.

use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::dek::{DekError, DekWrappingKey};
use crate::key_manager::{
    AES_GCM_NONCE_LEN, ARGON2_SALT_LEN, DERIVED_KEY_LEN, KeyDerivationError, KeyPurpose,
    MIN_CIPHERTEXT_LEN, ProtectedKeyError, SecretBytes, derive_password_key, derive_subkey,
    fill_random, generate_salt, load_and_recover_mldsa_private_key,
    load_and_recover_mlkem_private_key, save_mldsa_private_key_new, save_mlkem_private_key_new,
};
use crate::storage;

pub const VAULT_FILENAME: &str = "vault.qvvt";
pub const MANIFEST_FILENAME: &str = "manifest.qvmf";

pub const VAULT_MAGIC: &[u8; 4] = b"QVVT";
pub const VAULT_VERSION: u16 = 1;
pub const VAULT_RECORD_SIZE: usize = 50;

pub const MANIFEST_MAGIC: &[u8; 4] = b"QVMF";
pub const MANIFEST_VERSION: u16 = 1;
pub const MANIFEST_HEADER_SIZE: usize = 58;
pub const MAX_MANIFEST_RECORD_SIZE: usize = 16 * 1024 * 1024;
pub const MAX_MANIFEST_FILENAME_LEN: usize = 255;
pub const FIRST_REGULAR_INO: u64 = 2;
pub const MLKEM_STATE_FILENAME: &str = "mlkem_state.qvkm";
pub const MLDSA_PUBLIC_KEY_FILENAME: &str = "mldsa_public.qvdp";
const MLKEM_STATE_MAGIC: &[u8; 4] = b"QVK1";
const MLKEM_STATE_HEADER_LEN: usize =
    4 + 2 + 16 + crate::crypto::MLKEM768_PUBLIC_KEY_LEN + crate::crypto::MLKEM768_CIPHERTEXT_LEN;

const ARGON2_MEMORY_KIB_V1: u32 = 64 * 1024;
const ARGON2_ITERATIONS_V1: u32 = 3;
const ARGON2_PARALLELISM_V1: u32 = 1;

/// Validates that a 128-bit identifier (`vault_id` or `file_id`) is non-zero.
fn validate_non_zero_id(id: &[u8; 16], err: VaultError) -> Result<(), VaultError> {
    if id.iter().all(|&b| b == 0) {
        return Err(err);
    }
    Ok(())
}

/// Generates a fresh non-zero 128-bit identifier using the OS CSPRNG.
fn generate_non_zero_id() -> Result<[u8; 16], VaultError> {
    let mut id = [0_u8; 16];
    loop {
        fill_random(&mut id).map_err(VaultError::Random)?;
        if id.iter().any(|&b| b != 0) {
            return Ok(id);
        }
    }
}

/// Validates a manifest filename to prevent path traversal and invalid names.
pub fn validate_manifest_filename(name: &str) -> Result<(), VaultError> {
    if name.is_empty()
        || name.len() > MAX_MANIFEST_FILENAME_LEN
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(VaultError::InvalidFilename);
    }
    Ok(())
}

/// Persisted vault identity & Argon2id unlock header (`vault.qvvt`, 50 bytes).
///
/// Binary layout (big-endian):
/// - `[0..4]`   Magic: `b"QVVT"`
/// - `[4..6]`   Version: `u16` (`1`)
/// - `[6..22]`  Vault ID: 16 bytes (non-zero)
/// - `[22..38]` Argon2id salt: 16 bytes
/// - `[38..42]` Argon2id memory KiB: `u32`
/// - `[42..46]` Argon2id iterations: `u32`
/// - `[46..50]` Argon2id parallelism: `u32`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRecord {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub argon2_salt: [u8; ARGON2_SALT_LEN],
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
}

impl VaultRecord {
    pub fn to_bytes(&self) -> [u8; VAULT_RECORD_SIZE] {
        let mut out = [0_u8; VAULT_RECORD_SIZE];
        out[0..4].copy_from_slice(VAULT_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out[6..22].copy_from_slice(&self.vault_id);
        out[22..38].copy_from_slice(&self.argon2_salt);
        out[38..42].copy_from_slice(&self.argon2_memory_kib.to_be_bytes());
        out[42..46].copy_from_slice(&self.argon2_iterations.to_be_bytes());
        out[46..50].copy_from_slice(&self.argon2_parallelism.to_be_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() < VAULT_RECORD_SIZE {
            return Err(VaultError::TruncatedHeader);
        }
        if bytes.len() > VAULT_RECORD_SIZE {
            return Err(VaultError::OversizedRecord);
        }
        if &bytes[0..4] != VAULT_MAGIC {
            return Err(VaultError::InvalidMagic);
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != VAULT_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }

        let mut vault_id = [0_u8; 16];
        vault_id.copy_from_slice(&bytes[6..22]);
        validate_non_zero_id(&vault_id, VaultError::InvalidVaultId)?;

        let mut argon2_salt = [0_u8; ARGON2_SALT_LEN];
        argon2_salt.copy_from_slice(&bytes[22..38]);

        let argon2_memory_kib = u32::from_be_bytes([bytes[38], bytes[39], bytes[40], bytes[41]]);
        let argon2_iterations = u32::from_be_bytes([bytes[42], bytes[43], bytes[44], bytes[45]]);
        let argon2_parallelism = u32::from_be_bytes([bytes[46], bytes[47], bytes[48], bytes[49]]);

        if argon2_memory_kib != ARGON2_MEMORY_KIB_V1
            || argon2_iterations != ARGON2_ITERATIONS_V1
            || argon2_parallelism != ARGON2_PARALLELISM_V1
        {
            return Err(VaultError::UnsupportedVersion);
        }

        Ok(Self {
            version,
            vault_id,
            argon2_salt,
            argon2_memory_kib,
            argon2_iterations,
            argon2_parallelism,
        })
    }
}

/// A single persistent file mapping inside `VaultManifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub name: String,
    pub ino: u64,
    pub file_id: [u8; 16],
}

/// Authenticated directory/file-identity manifest persisted in `manifest.qvmf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultManifest {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub revision: u64,
    pub next_ino: u64,
    pub entries: Vec<ManifestEntry>,
}

impl VaultManifest {
    /// Creates an empty version-1 manifest for `vault_id`.
    pub fn new(vault_id: [u8; 16]) -> Result<Self, VaultError> {
        validate_non_zero_id(&vault_id, VaultError::InvalidVaultId)?;
        Ok(Self {
            version: MANIFEST_VERSION,
            vault_id,
            revision: 1,
            next_ino: FIRST_REGULAR_INO,
            entries: Vec::new(),
        })
    }

    /// Validates all structural invariants: version, non-zero IDs, valid filenames,
    /// inode bounds, and uniqueness of names, inodes, and file IDs.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.version != MANIFEST_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        validate_non_zero_id(&self.vault_id, VaultError::InvalidVaultId)?;
        if self.next_ino < FIRST_REGULAR_INO {
            return Err(VaultError::InvalidInode);
        }

        let mut seen_names = HashSet::with_capacity(self.entries.len());
        let mut seen_inos = HashSet::with_capacity(self.entries.len());
        let mut seen_file_ids = HashSet::with_capacity(self.entries.len());

        for entry in &self.entries {
            validate_manifest_filename(&entry.name)?;
            validate_non_zero_id(&entry.file_id, VaultError::InvalidFileId)?;

            if entry.ino < FIRST_REGULAR_INO || entry.ino >= self.next_ino {
                return Err(VaultError::InvalidInode);
            }
            if !seen_names.insert(entry.name.as_str()) {
                return Err(VaultError::DuplicateFilename);
            }
            if !seen_inos.insert(entry.ino) {
                return Err(VaultError::DuplicateInode);
            }
            if !seen_file_ids.insert(entry.file_id) {
                return Err(VaultError::DuplicateFileId);
            }
        }

        Ok(())
    }

    /// Serializes the plaintext manifest payload after validating invariants.
    pub fn serialize_plaintext(&self) -> Result<Vec<u8>, VaultError> {
        self.validate()?;

        let entry_count =
            u32::try_from(self.entries.len()).map_err(|_| VaultError::OversizedRecord)?;
        let mut out = Vec::with_capacity(36 + self.entries.len() * 48);
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.next_ino.to_be_bytes());
        out.extend_from_slice(&entry_count.to_be_bytes());

        for entry in &self.entries {
            let name_bytes = entry.name.as_bytes();
            let name_len =
                u16::try_from(name_bytes.len()).map_err(|_| VaultError::InvalidFilename)?;
            out.extend_from_slice(&entry.ino.to_be_bytes());
            out.extend_from_slice(&entry.file_id);
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_bytes);
        }

        Ok(out)
    }

    /// Deserializes and strictly validates a decrypted plaintext manifest payload.
    pub fn deserialize_plaintext(
        bytes: &[u8],
        expected_vault_id: &[u8; 16],
    ) -> Result<Self, VaultError> {
        const FIXED_HEADER: usize = 36;
        if bytes.len() < FIXED_HEADER {
            return Err(VaultError::MalformedManifest);
        }

        let mut vault_id = [0_u8; 16];
        vault_id.copy_from_slice(&bytes[0..16]);
        validate_non_zero_id(&vault_id, VaultError::InvalidVaultId)?;
        if &vault_id != expected_vault_id {
            return Err(VaultError::VaultIdMismatch);
        }

        let revision = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let next_ino = u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let entry_count = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]) as usize;

        let mut cursor = FIXED_HEADER;
        let min_entry_size = 27; // 8B ino + 16B file_id + 2B len + >=1B name
        if entry_count
            .checked_mul(min_entry_size)
            .is_none_or(|needed| cursor.saturating_add(needed) > bytes.len())
        {
            return Err(VaultError::MalformedManifest);
        }

        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            if cursor + 26 > bytes.len() {
                return Err(VaultError::MalformedManifest);
            }
            let ino = u64::from_be_bytes([
                bytes[cursor],
                bytes[cursor + 1],
                bytes[cursor + 2],
                bytes[cursor + 3],
                bytes[cursor + 4],
                bytes[cursor + 5],
                bytes[cursor + 6],
                bytes[cursor + 7],
            ]);
            cursor += 8;

            let mut file_id = [0_u8; 16];
            file_id.copy_from_slice(&bytes[cursor..cursor + 16]);
            cursor += 16;

            let name_len = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
            cursor += 2;

            if name_len == 0
                || name_len > MAX_MANIFEST_FILENAME_LEN
                || cursor + name_len > bytes.len()
            {
                return Err(VaultError::MalformedManifest);
            }

            let name = std::str::from_utf8(&bytes[cursor..cursor + name_len])
                .map_err(|_| VaultError::MalformedManifest)?
                .to_string();
            cursor += name_len;

            entries.push(ManifestEntry { name, ino, file_id });
        }

        if cursor != bytes.len() {
            return Err(VaultError::MalformedManifest);
        }

        let manifest = Self {
            version: MANIFEST_VERSION,
            vault_id,
            revision,
            next_ino,
            entries,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

/// Encrypted on-disk manifest envelope (`manifest.qvmf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedManifestRecord {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub record_salt: [u8; ARGON2_SALT_LEN],
    pub nonce: [u8; AES_GCM_NONCE_LEN],
    pub flags: u32,
    pub ciphertext: Vec<u8>,
}

impl EncryptedManifestRecord {
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let ct_len =
            u32::try_from(self.ciphertext.len()).map_err(|_| VaultError::OversizedRecord)?;
        let total = MANIFEST_HEADER_SIZE
            .checked_add(self.ciphertext.len())
            .ok_or(VaultError::OversizedRecord)?;
        if total > MAX_MANIFEST_RECORD_SIZE {
            return Err(VaultError::OversizedRecord);
        }

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.record_salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_MANIFEST_RECORD_SIZE {
            return Err(VaultError::OversizedRecord);
        }
        if bytes.len() < MANIFEST_HEADER_SIZE {
            return Err(VaultError::TruncatedHeader);
        }
        if &bytes[0..4] != MANIFEST_MAGIC {
            return Err(VaultError::InvalidMagic);
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != MANIFEST_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }

        let mut vault_id = [0_u8; 16];
        vault_id.copy_from_slice(&bytes[6..22]);
        validate_non_zero_id(&vault_id, VaultError::InvalidVaultId)?;

        let mut record_salt = [0_u8; ARGON2_SALT_LEN];
        record_salt.copy_from_slice(&bytes[22..38]);

        let mut nonce = [0_u8; AES_GCM_NONCE_LEN];
        nonce.copy_from_slice(&bytes[38..50]);

        let flags = u32::from_be_bytes([bytes[50], bytes[51], bytes[52], bytes[53]]);
        if flags != 0 {
            return Err(VaultError::UnsupportedVersion);
        }

        let ct_len = u32::from_be_bytes([bytes[54], bytes[55], bytes[56], bytes[57]]) as usize;
        if ct_len < MIN_CIPHERTEXT_LEN {
            return Err(VaultError::InvalidCiphertextLength);
        }

        let remaining = bytes.len() - MANIFEST_HEADER_SIZE;
        if remaining < ct_len {
            return Err(VaultError::TruncatedCiphertext);
        }
        if remaining > ct_len {
            return Err(VaultError::InvalidCiphertextLength);
        }

        Ok(Self {
            version,
            vault_id,
            record_salt,
            nonce,
            flags,
            ciphertext: bytes[MANIFEST_HEADER_SIZE..].to_vec(),
        })
    }
}

fn manifest_aad(version: u16, vault_id: &[u8; 16], record_salt: &[u8; ARGON2_SALT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(56);
    aad.extend_from_slice(b"QuantumVault/manifest/");
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(record_salt);
    aad
}

/// Derives a unique per-save AES-256-GCM key from `manifest_key` and `record_salt`.
fn derive_manifest_record_key(
    manifest_key: &SecretBytes,
    record_salt: &[u8; ARGON2_SALT_LEN],
) -> Result<SecretBytes, VaultError> {
    let hkdf = Hkdf::<Sha256>::new(Some(record_salt), manifest_key.expose());
    let mut out = vec![0_u8; DERIVED_KEY_LEN];
    if hkdf
        .expand(b"QuantumVault/v1/manifest-record", &mut out)
        .is_err()
    {
        out.zeroize();
        return Err(VaultError::Derivation(KeyDerivationError::HkdfExpand));
    }
    Ok(SecretBytes::new(out))
}

fn encrypt_manifest(
    manifest: &VaultManifest,
    manifest_key: &SecretBytes,
) -> Result<EncryptedManifestRecord, VaultError> {
    let mut plaintext = manifest.serialize_plaintext()?;
    let record_salt = generate_salt().map_err(VaultError::Random)?;
    let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
    fill_random(&mut nonce_bytes).map_err(VaultError::Random)?;

    let record_key = derive_manifest_record_key(manifest_key, &record_salt)?;
    let cipher = Aes256Gcm::new_from_slice(record_key.expose())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let aad = manifest_aad(MANIFEST_VERSION, &manifest.vault_id, &record_salt);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let encrypt_res = cipher.encrypt(
        nonce,
        Payload {
            msg: &plaintext,
            aad: &aad,
        },
    );
    plaintext.zeroize();

    let ciphertext = encrypt_res.map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(EncryptedManifestRecord {
        version: MANIFEST_VERSION,
        vault_id: manifest.vault_id,
        record_salt,
        nonce: nonce_bytes,
        flags: 0,
        ciphertext,
    })
}

fn decrypt_manifest(
    record: &EncryptedManifestRecord,
    manifest_key: &SecretBytes,
    expected_vault_id: &[u8; 16],
) -> Result<VaultManifest, VaultError> {
    if record.version != MANIFEST_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    if &record.vault_id != expected_vault_id {
        return Err(VaultError::VaultIdMismatch);
    }

    let record_key = derive_manifest_record_key(manifest_key, &record.record_salt)?;
    let cipher = Aes256Gcm::new_from_slice(record_key.expose())
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let aad = manifest_aad(record.version, &record.vault_id, &record.record_salt);
    let nonce = Nonce::from_slice(&record.nonce);

    let mut plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &record.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let res = VaultManifest::deserialize_plaintext(&plaintext, expected_vault_id);
    plaintext.zeroize();
    res
}

/// RAII guard for an exclusive cross-process file lock on `<filename>.lock`.
pub struct VaultLockGuard {
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    _marker: (),
}

#[cfg(unix)]
impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` is an open file descriptor owned by this guard.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(unix)]
fn acquire_file_lock(directory: &Path, filename: &str) -> io::Result<VaultLockGuard> {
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
            return Ok(VaultLockGuard { file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Non-Unix fallback: no OS-level file lock is acquired.
/// Cross-process locking is NOT provided on non-Unix targets.
#[cfg(not(unix))]
fn acquire_file_lock(_directory: &Path, _filename: &str) -> io::Result<VaultLockGuard> {
    Ok(VaultLockGuard { _marker: () })
}

/// Persistence backend abstraction for vault and manifest files.
///
/// Production code uses `AtomicVaultPersistence`, which delegates to
/// `crate::storage::{atomic_create_new, atomic_write}` and Unix `flock(LOCK_EX)`.
pub trait VaultPersistence: Send + Sync {
    fn acquire_lock(&self, directory: &Path, filename: &str) -> io::Result<VaultLockGuard>;
    fn create_new_atomic(
        &self,
        directory: &Path,
        filename: &str,
        contents: &[u8],
    ) -> io::Result<()>;
    fn write_atomic(&self, directory: &Path, filename: &str, contents: &[u8]) -> io::Result<()>;
    fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>>;
    fn remove_file(&self, directory: &Path, filename: &str) -> io::Result<()>;
    fn exists(&self, directory: &Path, filename: &str) -> bool;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AtomicVaultPersistence;

impl VaultPersistence for AtomicVaultPersistence {
    fn acquire_lock(&self, directory: &Path, filename: &str) -> io::Result<VaultLockGuard> {
        acquire_file_lock(directory, filename)
    }

    fn create_new_atomic(
        &self,
        directory: &Path,
        filename: &str,
        contents: &[u8],
    ) -> io::Result<()> {
        storage::atomic_create_new(directory, filename, contents)
    }

    fn write_atomic(&self, directory: &Path, filename: &str, contents: &[u8]) -> io::Result<()> {
        storage::atomic_write(directory, filename, contents)
    }

    fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>> {
        fs::read(directory.join(filename))
    }

    fn remove_file(&self, directory: &Path, filename: &str) -> io::Result<()> {
        fs::remove_file(directory.join(filename))
    }

    fn exists(&self, directory: &Path, filename: &str) -> bool {
        directory.join(filename).exists()
    }
}

struct UnlockedSecrets {
    manifest_key: SecretBytes,
    dek_wrapping_key: DekWrappingKey,
    mldsa_private_key: Option<SecretBytes>,
    mldsa_public_key: Option<Vec<u8>>,
}

/// Unlocked QuantumVault session holding derived vault keys and the in-memory manifest.
///
/// Calling `lock()` or dropping `VaultSession` zeroizes all held secret key material.
pub struct VaultSession<P: VaultPersistence = AtomicVaultPersistence> {
    vault_dir: PathBuf,
    vault_id: [u8; 16],
    secrets: Option<UnlockedSecrets>,
    manifest: VaultManifest,
    reconciliation_required: bool,
    persistence: P,
}

impl<P: VaultPersistence> fmt::Debug for VaultSession<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSession")
            .field("vault_dir", &self.vault_dir)
            .field("unlocked", &self.secrets.is_some())
            .field("reconciliation_required", &self.reconciliation_required)
            .field("manifest_revision", &self.manifest.revision)
            .field("entry_count", &self.manifest.entries.len())
            .finish()
    }
}

impl VaultSession<AtomicVaultPersistence> {
    /// Initializes a brand-new vault in `vault_dir` using `password`.
    ///
    /// Fails closed with `VaultError::AlreadyExists` if `vault.qvvt` or
    /// `manifest.qvmf` already exists.
    pub fn init(vault_dir: &Path, password: &[u8]) -> Result<Self, VaultError> {
        Self::init_with_backend(vault_dir, password, AtomicVaultPersistence)
    }

    /// Unlocks an existing vault in `vault_dir` using `password`, authenticating
    /// `manifest.qvmf` before returning the unlocked session.
    pub fn unlock(vault_dir: &Path, password: &[u8]) -> Result<Self, VaultError> {
        Self::unlock_with_backend(vault_dir, password, AtomicVaultPersistence)
    }
}

impl<P: VaultPersistence> VaultSession<P> {
    /// Initializes a new vault using an explicit `VaultPersistence` backend.
    ///
    /// Serialized by an exclusive initialization lock on `vault.qvvt.lock`.
    /// If `manifest.qvmf` creation fails after `vault.qvvt` was created by this
    /// attempt, `vault.qvvt` is cleaned up before releasing the lock.
    pub fn init_with_backend(
        vault_dir: &Path,
        password: &[u8],
        persistence: P,
    ) -> Result<Self, VaultError> {
        if !vault_dir.is_dir() {
            return Err(VaultError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "vault directory does not exist",
            )));
        }

        let _init_lock = persistence
            .acquire_lock(vault_dir, VAULT_FILENAME)
            .map_err(VaultError::Io)?;

        if persistence.exists(vault_dir, VAULT_FILENAME)
            || persistence.exists(vault_dir, MANIFEST_FILENAME)
        {
            return Err(VaultError::AlreadyExists);
        }

        let vault_id = generate_non_zero_id()?;
        let argon2_salt = generate_salt().map_err(VaultError::Random)?;

        let vault_record = VaultRecord {
            version: VAULT_VERSION,
            vault_id,
            argon2_salt,
            argon2_memory_kib: ARGON2_MEMORY_KIB_V1,
            argon2_iterations: ARGON2_ITERATIONS_V1,
            argon2_parallelism: ARGON2_PARALLELISM_V1,
        };

        let password_key = derive_password_key(password, &vault_record.argon2_salt)?;
        let vault_master = derive_subkey(
            password_key.expose(),
            &vault_record.vault_id,
            KeyPurpose::VaultMaster,
        )?;
        let manifest_key = derive_subkey(
            vault_master.expose(),
            &vault_record.vault_id,
            KeyPurpose::ManifestProtection,
        )?;
        let manifest = VaultManifest::new(vault_id)?;
        let encrypted_manifest = encrypt_manifest(&manifest, &manifest_key)?;
        let manifest_bytes = encrypted_manifest.to_bytes()?;

        let (dek_wrapping_key, mldsa_private_key, mldsa_public_key) =
            initialize_pqc_keys(vault_dir, password, vault_id)?;
        let secrets = UnlockedSecrets {
            manifest_key,
            dek_wrapping_key,
            mldsa_private_key: Some(mldsa_private_key),
            mldsa_public_key: Some(mldsa_public_key),
        };

        if let Err(err) =
            persistence.create_new_atomic(vault_dir, VAULT_FILENAME, &vault_record.to_bytes())
        {
            remove_pqc_key_files(vault_dir);
            return Err(map_create_error(err, VaultError::AlreadyExists));
        }

        if let Err(err) =
            persistence.create_new_atomic(vault_dir, MANIFEST_FILENAME, &manifest_bytes)
        {
            // Only remove `vault.qvvt` created by this attempt under `_init_lock`.
            let _ = persistence.remove_file(vault_dir, VAULT_FILENAME);
            remove_pqc_key_files(vault_dir);
            return Err(map_create_error(err, VaultError::AlreadyExists));
        }

        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            vault_id,
            secrets: Some(secrets),
            manifest,
            reconciliation_required: false,
            persistence,
        })
    }

    /// Unlocks an existing vault using an explicit `VaultPersistence` backend.
    pub fn unlock_with_backend(
        vault_dir: &Path,
        password: &[u8],
        persistence: P,
    ) -> Result<Self, VaultError> {
        let vault_bytes = persistence
            .read_file(vault_dir, VAULT_FILENAME)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    VaultError::MissingVault
                } else {
                    VaultError::Io(err)
                }
            })?;
        let vault_record = VaultRecord::from_bytes(&vault_bytes)?;

        let _manifest_lock = persistence
            .acquire_lock(vault_dir, MANIFEST_FILENAME)
            .map_err(VaultError::Io)?;

        let manifest_bytes = persistence
            .read_file(vault_dir, MANIFEST_FILENAME)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    VaultError::MissingManifest
                } else {
                    VaultError::Io(err)
                }
            })?;
        let encrypted_manifest = EncryptedManifestRecord::from_bytes(&manifest_bytes)?;
        if encrypted_manifest.vault_id != vault_record.vault_id {
            return Err(VaultError::VaultIdMismatch);
        }

        let secrets = derive_vault_secrets(vault_dir, password, &vault_record)?;
        let manifest = decrypt_manifest(
            &encrypted_manifest,
            &secrets.manifest_key,
            &vault_record.vault_id,
        )?;

        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            vault_id: vault_record.vault_id,
            secrets: Some(secrets),
            manifest,
            reconciliation_required: false,
            persistence,
        })
    }

    /// Locks the vault and immediately drops/zeroizes all derived secret material.
    pub fn lock(&mut self) {
        self.secrets = None;
        for entry in &mut self.manifest.entries {
            entry.name.zeroize();
            entry.ino.zeroize();
            entry.file_id.zeroize();
        }
        self.manifest.entries.clear();
        self.manifest.revision.zeroize();
        self.manifest.next_ino = FIRST_REGULAR_INO;
    }

    /// Returns `true` if the vault is currently unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.secrets.is_some()
    }

    /// Returns `true` if an ambiguous persistence failure occurred and `reload_manifest()`
    /// must be called before any further manifest writes are allowed.
    pub fn needs_reconciliation(&self) -> bool {
        self.reconciliation_required
    }

    /// Returns the vault's 128-bit identity.
    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }

    /// Returns a reference to the current in-memory manifest.
    pub fn manifest(&self) -> Result<&VaultManifest, VaultError> {
        if self.secrets.is_none() {
            return Err(VaultError::VaultLocked);
        }
        Ok(&self.manifest)
    }

    /// Returns the derived `DekWrappingKey` while the vault is unlocked.
    pub fn dek_wrapping_key(&self) -> Result<&DekWrappingKey, VaultError> {
        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        Ok(&secrets.dek_wrapping_key)
    }

    /// Returns true when this vault uses ML-KEM for DEK wrapping and ML-DSA for file signatures.
    pub fn pqc_enabled(&self) -> bool {
        self.secrets.as_ref().is_some_and(|secrets| {
            secrets.mldsa_private_key.is_some() && secrets.mldsa_public_key.is_some()
        })
    }

    /// Enables PQC keys for a legacy vault only while it has no files.
    /// Existing file DEKs are not silently rewrapped; callers receive an error
    /// when a non-empty legacy vault needs an explicit migration procedure.
    pub fn enable_pqc(&mut self, password: &[u8]) -> Result<(), VaultError> {
        if self.secrets.is_none() {
            return Err(VaultError::VaultLocked);
        }
        if self.pqc_enabled() {
            return Ok(());
        }
        if !self.manifest()?.entries.is_empty() {
            return Err(VaultError::Pqc(
                "cannot enable PQC keys for a non-empty legacy vault; migrate its DEKs first"
                    .to_owned(),
            ));
        }

        let (dek_wrapping_key, mldsa_private_key, mldsa_public_key) =
            initialize_pqc_keys(&self.vault_dir, password, self.vault_id)?;
        let secrets = self.secrets.as_mut().ok_or(VaultError::VaultLocked)?;
        secrets.dek_wrapping_key = dek_wrapping_key;
        secrets.mldsa_private_key = Some(mldsa_private_key);
        secrets.mldsa_public_key = Some(mldsa_public_key);
        Ok(())
    }

    /// Internal signing-key access for the encrypted backing store.
    pub(crate) fn mldsa_private_key(&self) -> Result<&[u8], VaultError> {
        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        secrets
            .mldsa_private_key
            .as_ref()
            .map(SecretBytes::expose)
            .ok_or_else(|| VaultError::Pqc("ML-DSA signing key is unavailable".to_owned()))
    }

    /// Public verification-key access for the encrypted backing store.
    pub(crate) fn mldsa_public_key(&self) -> Result<&[u8], VaultError> {
        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        secrets
            .mldsa_public_key
            .as_deref()
            .ok_or_else(|| VaultError::Pqc("ML-DSA verification key is unavailable".to_owned()))
    }

    /// Reads and authenticates `manifest.qvmf` from disk. Caller must hold the manifest lock.
    fn read_and_decrypt_manifest_locked(
        &self,
        secrets: &UnlockedSecrets,
    ) -> Result<VaultManifest, VaultError> {
        let bytes = self
            .persistence
            .read_file(&self.vault_dir, MANIFEST_FILENAME)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    VaultError::MissingManifest
                } else {
                    VaultError::Io(err)
                }
            })?;
        let encrypted = EncryptedManifestRecord::from_bytes(&bytes)?;
        decrypt_manifest(&encrypted, &secrets.manifest_key, &self.vault_id)
    }

    /// Validates, encrypts, and atomically persists `candidate` after verifying
    /// on-disk revision matches `expected_revision`. Caller must hold the manifest lock.
    fn persist_manifest_locked(
        &mut self,
        expected_revision: u64,
        mut candidate: VaultManifest,
    ) -> Result<(), VaultError> {
        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        let disk_manifest = self.read_and_decrypt_manifest_locked(secrets)?;
        if disk_manifest.revision != expected_revision {
            return Err(VaultError::RevisionConflict);
        }

        candidate.revision = expected_revision
            .checked_add(1)
            .ok_or(VaultError::MalformedManifest)?;
        candidate.validate()?;

        let encrypted = encrypt_manifest(&candidate, &secrets.manifest_key)?;
        let bytes = encrypted.to_bytes()?;
        if let Err(err) = self
            .persistence
            .write_atomic(&self.vault_dir, MANIFEST_FILENAME, &bytes)
        {
            // Disk state may have been updated (e.g. post-rename dir sync failure).
            // Refuse further writes until `reload_manifest()` reconciles disk state.
            self.reconciliation_required = true;
            return Err(VaultError::Io(err));
        }

        self.manifest = candidate;
        Ok(())
    }

    /// Atomically persists the current manifest to `manifest.qvmf` with an incremented revision.
    ///
    /// Acquires `manifest.qvmf.lock`, verifies the on-disk revision matches this session's
    /// revision, and fails closed if locked, stale, or reconciliation is required.
    pub fn save_manifest(&mut self) -> Result<(), VaultError> {
        if self.secrets.is_none() {
            return Err(VaultError::VaultLocked);
        }
        if self.reconciliation_required {
            return Err(VaultError::ReconciliationRequired);
        }

        let _manifest_lock = self
            .persistence
            .acquire_lock(&self.vault_dir, MANIFEST_FILENAME)
            .map_err(VaultError::Io)?;

        let expected_revision = self.manifest.revision;
        let candidate = self.manifest.clone();
        self.persist_manifest_locked(expected_revision, candidate)
    }

    /// Reloads and authenticates `manifest.qvmf` from disk into this unlocked session,
    /// clearing `reconciliation_required` only when authentication succeeds.
    pub fn reload_manifest(&mut self) -> Result<(), VaultError> {
        if self.secrets.is_none() {
            return Err(VaultError::VaultLocked);
        }

        let _manifest_lock = self
            .persistence
            .acquire_lock(&self.vault_dir, MANIFEST_FILENAME)
            .map_err(VaultError::Io)?;

        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        let loaded = self.read_and_decrypt_manifest_locked(secrets)?;
        self.manifest = loaded;
        self.reconciliation_required = false;
        Ok(())
    }

    /// Registers a new `(name, ino, file_id)` mapping in the manifest under an exclusive
    /// manifest lock and persists it atomically.
    pub fn register_file(&mut self, name: &str) -> Result<ManifestEntry, VaultError> {
        if self.secrets.is_none() {
            return Err(VaultError::VaultLocked);
        }
        if self.reconciliation_required {
            return Err(VaultError::ReconciliationRequired);
        }
        validate_manifest_filename(name)?;

        let _manifest_lock = self
            .persistence
            .acquire_lock(&self.vault_dir, MANIFEST_FILENAME)
            .map_err(VaultError::Io)?;

        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        let disk_manifest = self.read_and_decrypt_manifest_locked(secrets)?;
        if disk_manifest.revision != self.manifest.revision {
            return Err(VaultError::RevisionConflict);
        }
        if disk_manifest.entries.iter().any(|e| e.name == name) {
            return Err(VaultError::DuplicateFilename);
        }

        let ino = disk_manifest.next_ino;
        let next_ino = ino.checked_add(1).ok_or(VaultError::InvalidInode)?;
        let file_id = generate_non_zero_id()?;
        let entry = ManifestEntry {
            name: name.to_string(),
            ino,
            file_id,
        };

        let expected_revision = disk_manifest.revision;
        let mut candidate = disk_manifest;
        candidate.next_ino = next_ino;
        candidate.entries.push(entry.clone());

        self.persist_manifest_locked(expected_revision, candidate)?;
        Ok(entry)
    }

    /// Removes a file mapping by `name` under an exclusive manifest lock and persists
    /// the updated manifest atomically.
    pub fn remove_file(&mut self, name: &str) -> Result<ManifestEntry, VaultError> {
        if self.secrets.is_none() {
            return Err(VaultError::VaultLocked);
        }
        if self.reconciliation_required {
            return Err(VaultError::ReconciliationRequired);
        }
        validate_manifest_filename(name)?;

        let _manifest_lock = self
            .persistence
            .acquire_lock(&self.vault_dir, MANIFEST_FILENAME)
            .map_err(VaultError::Io)?;

        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        let disk_manifest = self.read_and_decrypt_manifest_locked(secrets)?;
        if disk_manifest.revision != self.manifest.revision {
            return Err(VaultError::RevisionConflict);
        }

        let pos = disk_manifest
            .entries
            .iter()
            .position(|e| e.name == name)
            .ok_or(VaultError::EntryNotFound)?;

        let expected_revision = disk_manifest.revision;
        let mut candidate = disk_manifest;
        let removed = candidate.entries.remove(pos);

        self.persist_manifest_locked(expected_revision, candidate)?;
        Ok(removed)
    }

    /// Renames a manifest entry without changing its inode or file ID.
    /// The update is persisted as one authenticated manifest replacement.
    pub fn rename_file(&mut self, old_name: &str, new_name: &str) -> Result<(), VaultError> {
        if self.secrets.is_none() {
            return Err(VaultError::VaultLocked);
        }
        if self.reconciliation_required {
            return Err(VaultError::ReconciliationRequired);
        }
        validate_manifest_filename(old_name)?;
        validate_manifest_filename(new_name)?;

        let _manifest_lock = self
            .persistence
            .acquire_lock(&self.vault_dir, MANIFEST_FILENAME)
            .map_err(VaultError::Io)?;
        let secrets = self.secrets.as_ref().ok_or(VaultError::VaultLocked)?;
        let disk_manifest = self.read_and_decrypt_manifest_locked(secrets)?;
        if disk_manifest.revision != self.manifest.revision {
            return Err(VaultError::RevisionConflict);
        }
        if disk_manifest
            .entries
            .iter()
            .any(|entry| entry.name == new_name)
        {
            return Err(VaultError::DuplicateFilename);
        }
        let pos = disk_manifest
            .entries
            .iter()
            .position(|entry| entry.name == old_name)
            .ok_or(VaultError::EntryNotFound)?;

        let expected_revision = disk_manifest.revision;
        let mut candidate = disk_manifest;
        candidate.entries[pos].name = new_name.to_string();
        self.persist_manifest_locked(expected_revision, candidate)?;
        Ok(())
    }
}

impl<P: VaultPersistence> Drop for VaultSession<P> {
    fn drop(&mut self) {
        self.lock();
    }
}

fn derive_vault_secrets(
    vault_dir: &Path,
    password: &[u8],
    vault_record: &VaultRecord,
) -> Result<UnlockedSecrets, VaultError> {
    let password_key = derive_password_key(password, &vault_record.argon2_salt)?;
    let vault_master = derive_subkey(
        password_key.expose(),
        &vault_record.vault_id,
        KeyPurpose::VaultMaster,
    )?;
    let manifest_key = derive_subkey(
        vault_master.expose(),
        &vault_record.vault_id,
        KeyPurpose::ManifestProtection,
    )?;
    let kem_path = vault_dir.join(MLKEM_STATE_FILENAME);
    let (dek_wrapping_key, mldsa_private_key, mldsa_public_key) = if kem_path.exists() {
        let state_bytes = fs::read(&kem_path).map_err(VaultError::Io)?;
        let (public_key, ciphertext) = decode_mlkem_state(&state_bytes, &vault_record.vault_id)?;
        let kem_private =
            load_and_recover_mlkem_private_key(vault_dir, password, &vault_record.vault_id)
                .map_err(map_unlock_protected_key_error)?;
        let shared_secret = crate::crypto::mlkem768_decapsulate(&ciphertext, kem_private.expose())
            .map_err(|error| VaultError::Pqc(error.to_owned()))?;
        let dek_wrapping_key =
            DekWrappingKey::derive(shared_secret.expose(), &vault_record.vault_id)?;
        let mldsa_private_key =
            load_and_recover_mldsa_private_key(vault_dir, password, &vault_record.vault_id)
                .map_err(map_unlock_protected_key_error)?;
        let mldsa_public_key =
            fs::read(vault_dir.join(MLDSA_PUBLIC_KEY_FILENAME)).map_err(VaultError::Io)?;
        if public_key.len() != crate::crypto::MLKEM768_PUBLIC_KEY_LEN
            || mldsa_public_key.len() != crate::crypto::MLDSA65_PUBLIC_KEY_LEN
        {
            return Err(VaultError::Pqc(
                "invalid persisted post-quantum key length".to_owned(),
            ));
        }
        (
            dek_wrapping_key,
            Some(mldsa_private_key),
            Some(mldsa_public_key),
        )
    } else {
        // Existing prototype vaults predate the PQC key records. Preserve their
        // current AES/Argon2/HKDF behavior; they remain explicitly non-PQC until migrated.
        (
            DekWrappingKey::derive(vault_master.expose(), &vault_record.vault_id)?,
            None,
            None,
        )
    };
    Ok(UnlockedSecrets {
        manifest_key,
        dek_wrapping_key,
        mldsa_private_key,
        mldsa_public_key,
    })
}

fn initialize_pqc_keys(
    vault_dir: &Path,
    password: &[u8],
    vault_id: [u8; 16],
) -> Result<(DekWrappingKey, SecretBytes, Vec<u8>), VaultError> {
    for filename in [
        MLKEM_STATE_FILENAME,
        MLDSA_PUBLIC_KEY_FILENAME,
        crate::key_manager::MLKEM_PRIVATE_KEY_FILENAME,
        crate::key_manager::MLDSA_PRIVATE_KEY_FILENAME,
    ] {
        if fs::symlink_metadata(vault_dir.join(filename)).is_ok() {
            return Err(VaultError::Pqc(format!(
                "refusing to overwrite existing key file {filename}"
            )));
        }
    }

    let mut created = Vec::new();
    let result = (|| {
        let (kem_public, kem_private) = crate::crypto::mlkem768_generate_keypair()
            .map_err(|error| VaultError::Pqc(error.to_owned()))?;
        let (kem_ciphertext, shared_secret) = crate::crypto::mlkem768_encapsulate(&kem_public)
            .map_err(|error| VaultError::Pqc(error.to_owned()))?;
        let dek_wrapping_key = DekWrappingKey::derive(shared_secret.expose(), &vault_id)?;
        let state = encode_mlkem_state(vault_id, &kem_public, &kem_ciphertext)?;
        crate::storage::atomic_create_new(vault_dir, MLKEM_STATE_FILENAME, &state)
            .map_err(VaultError::Io)?;
        created.push(MLKEM_STATE_FILENAME);

        save_mlkem_private_key_new(vault_dir, password, vault_id, kem_private.expose())?;
        created.push(crate::key_manager::MLKEM_PRIVATE_KEY_FILENAME);

        let (mldsa_public_key, mldsa_private_key) = crate::crypto::mldsa65_generate_keypair()
            .map_err(|error| VaultError::Pqc(error.to_owned()))?;
        crate::storage::atomic_create_new(vault_dir, MLDSA_PUBLIC_KEY_FILENAME, &mldsa_public_key)
            .map_err(VaultError::Io)?;
        created.push(MLDSA_PUBLIC_KEY_FILENAME);
        save_mldsa_private_key_new(vault_dir, password, vault_id, mldsa_private_key.expose())?;
        created.push(crate::key_manager::MLDSA_PRIVATE_KEY_FILENAME);
        Ok((dek_wrapping_key, mldsa_private_key, mldsa_public_key))
    })();

    if result.is_err() {
        for filename in created {
            let _ = fs::remove_file(vault_dir.join(filename));
        }
    }
    result
}

fn remove_pqc_key_files(vault_dir: &Path) {
    for filename in [
        MLKEM_STATE_FILENAME,
        MLDSA_PUBLIC_KEY_FILENAME,
        crate::key_manager::MLKEM_PRIVATE_KEY_FILENAME,
        crate::key_manager::MLDSA_PRIVATE_KEY_FILENAME,
    ] {
        let _ = fs::remove_file(vault_dir.join(filename));
    }
}

fn encode_mlkem_state(
    vault_id: [u8; 16],
    public_key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    if public_key.len() != crate::crypto::MLKEM768_PUBLIC_KEY_LEN
        || ciphertext.len() != crate::crypto::MLKEM768_CIPHERTEXT_LEN
    {
        return Err(VaultError::Pqc(
            "invalid ML-KEM-768 material length".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(MLKEM_STATE_HEADER_LEN);
    bytes.extend_from_slice(MLKEM_STATE_MAGIC);
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    bytes.extend_from_slice(&vault_id);
    bytes.extend_from_slice(public_key);
    bytes.extend_from_slice(ciphertext);
    Ok(bytes)
}

fn decode_mlkem_state(
    bytes: &[u8],
    expected_vault_id: &[u8; 16],
) -> Result<(Vec<u8>, Vec<u8>), VaultError> {
    if bytes.len() != MLKEM_STATE_HEADER_LEN {
        return Err(VaultError::Pqc(
            "invalid ML-KEM state record length".to_owned(),
        ));
    }
    if &bytes[..4] != MLKEM_STATE_MAGIC || u16::from_be_bytes([bytes[4], bytes[5]]) != 1 {
        return Err(VaultError::Pqc(
            "unsupported ML-KEM state record".to_owned(),
        ));
    }
    if &bytes[6..22] != expected_vault_id {
        return Err(VaultError::VaultIdMismatch);
    }
    let public_end = 22 + crate::crypto::MLKEM768_PUBLIC_KEY_LEN;
    Ok((bytes[22..public_end].to_vec(), bytes[public_end..].to_vec()))
}

fn map_create_error(err: io::Error, already_exists: VaultError) -> VaultError {
    if err.kind() == io::ErrorKind::AlreadyExists {
        already_exists
    } else {
        VaultError::Io(err)
    }
}

/// Errors returned by vault initialization, unlock, locking, and manifest operations.
#[derive(Debug)]
pub enum VaultError {
    MissingVault,
    MissingManifest,
    AlreadyExists,
    VaultLocked,
    AuthenticationFailed,
    InvalidMagic,
    UnsupportedVersion,
    TruncatedHeader,
    TruncatedCiphertext,
    InvalidCiphertextLength,
    OversizedRecord,
    InvalidVaultId,
    VaultIdMismatch,
    InvalidFileId,
    InvalidInode,
    InvalidFilename,
    DuplicateFilename,
    DuplicateInode,
    DuplicateFileId,
    EntryNotFound,
    RevisionConflict,
    ReconciliationRequired,
    MalformedManifest,
    Pqc(String),
    ProtectedKey(crate::key_manager::ProtectedKeyError),
    Derivation(KeyDerivationError),
    Dek(DekError),
    Random(getrandom::Error),
    Io(io::Error),
}

impl From<KeyDerivationError> for VaultError {
    fn from(err: KeyDerivationError) -> Self {
        Self::Derivation(err)
    }
}

impl From<crate::key_manager::ProtectedKeyError> for VaultError {
    fn from(err: crate::key_manager::ProtectedKeyError) -> Self {
        Self::ProtectedKey(err)
    }
}

impl From<DekError> for VaultError {
    fn from(err: DekError) -> Self {
        Self::Dek(err)
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingVault => write!(f, "vault metadata file (vault.qvvt) is missing"),
            Self::MissingManifest => write!(f, "vault manifest file (manifest.qvmf) is missing"),
            Self::AlreadyExists => write!(f, "vault already exists in target directory"),
            Self::VaultLocked => write!(f, "vault is locked"),
            Self::AuthenticationFailed => {
                write!(
                    f,
                    "vault authentication failed (wrong password or tampered authenticated data)"
                )
            }
            Self::InvalidMagic => write!(f, "invalid vault or manifest magic bytes"),
            Self::UnsupportedVersion => write!(f, "unsupported vault or manifest version"),
            Self::TruncatedHeader => write!(f, "truncated vault or manifest header"),
            Self::TruncatedCiphertext => write!(f, "truncated manifest ciphertext"),
            Self::InvalidCiphertextLength => write!(f, "invalid manifest ciphertext length"),
            Self::OversizedRecord => write!(f, "vault or manifest record exceeds size limit"),
            Self::InvalidVaultId => write!(f, "invalid zero vault ID"),
            Self::VaultIdMismatch => write!(f, "vault ID mismatch between vault and manifest"),
            Self::InvalidFileId => write!(f, "invalid zero file ID in manifest"),
            Self::InvalidInode => write!(f, "invalid inode number in manifest"),
            Self::InvalidFilename => write!(f, "invalid or unsafe filename in manifest"),
            Self::DuplicateFilename => write!(f, "duplicate filename in manifest"),
            Self::DuplicateInode => write!(f, "duplicate inode number in manifest"),
            Self::DuplicateFileId => write!(f, "duplicate file ID in manifest"),
            Self::EntryNotFound => write!(f, "manifest entry not found"),
            Self::RevisionConflict => write!(
                f,
                "manifest revision conflict (on-disk manifest was modified by another writer)"
            ),
            Self::ReconciliationRequired => write!(
                f,
                "manifest persistence failed ambiguously; call reload_manifest() to reconcile"
            ),
            Self::MalformedManifest => write!(f, "malformed manifest payload"),
            Self::Pqc(e) => write!(f, "post-quantum key error: {e}"),
            Self::ProtectedKey(e) => write!(f, "protected-key error: {e}"),
            Self::Derivation(e) => write!(f, "key derivation error: {e}"),
            Self::Dek(e) => write!(f, "DEK wrapping key error: {e}"),
            Self::Random(e) => write!(f, "CSPRNG error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl Error for VaultError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Derivation(e) => Some(e),
            Self::ProtectedKey(e) => Some(e),
            Self::Dek(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

fn map_unlock_protected_key_error(error: ProtectedKeyError) -> VaultError {
    match error {
        ProtectedKeyError::Authentication => VaultError::AuthenticationFailed,
        other => VaultError::ProtectedKey(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "quantumvault-vault-test-{}-{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn snapshot_stored_files(dir: &Path) -> io::Result<BTreeMap<std::ffi::OsString, Vec<u8>>> {
        let mut snapshot = BTreeMap::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file()
                || entry.file_name().to_string_lossy().ends_with(".lock")
            {
                continue;
            }
            snapshot.insert(entry.file_name(), fs::read(entry.path())?);
        }
        Ok(snapshot)
    }

    struct FailWriteVaultPersistence {
        inner: AtomicVaultPersistence,
        fail_writes: AtomicBool,
    }

    impl VaultPersistence for FailWriteVaultPersistence {
        fn acquire_lock(&self, directory: &Path, filename: &str) -> io::Result<VaultLockGuard> {
            self.inner.acquire_lock(directory, filename)
        }

        fn create_new_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected create_new_atomic failure"));
            }
            self.inner.create_new_atomic(directory, filename, contents)
        }

        fn write_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected write_atomic failure"));
            }
            self.inner.write_atomic(directory, filename, contents)
        }

        fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>> {
            self.inner.read_file(directory, filename)
        }

        fn remove_file(&self, directory: &Path, filename: &str) -> io::Result<()> {
            self.inner.remove_file(directory, filename)
        }

        fn exists(&self, directory: &Path, filename: &str) -> bool {
            self.inner.exists(directory, filename)
        }
    }

    struct PostRenameSyncFailPersistence {
        inner: AtomicVaultPersistence,
        fail_after_rename: AtomicBool,
    }

    impl VaultPersistence for PostRenameSyncFailPersistence {
        fn acquire_lock(&self, directory: &Path, filename: &str) -> io::Result<VaultLockGuard> {
            self.inner.acquire_lock(directory, filename)
        }

        fn create_new_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            self.inner.create_new_atomic(directory, filename, contents)
        }

        fn write_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            self.inner.write_atomic(directory, filename, contents)?;
            if self.fail_after_rename.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected post-rename dir sync failure"));
            }
            Ok(())
        }

        fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>> {
            self.inner.read_file(directory, filename)
        }

        fn remove_file(&self, directory: &Path, filename: &str) -> io::Result<()> {
            self.inner.remove_file(directory, filename)
        }

        fn exists(&self, directory: &Path, filename: &str) -> bool {
            self.inner.exists(directory, filename)
        }
    }

    struct FailManifestCreatePersistence {
        inner: AtomicVaultPersistence,
        fail_manifest: AtomicBool,
    }

    impl VaultPersistence for FailManifestCreatePersistence {
        fn acquire_lock(&self, directory: &Path, filename: &str) -> io::Result<VaultLockGuard> {
            self.inner.acquire_lock(directory, filename)
        }

        fn create_new_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            if filename == MANIFEST_FILENAME && self.fail_manifest.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected manifest create failure"));
            }
            self.inner.create_new_atomic(directory, filename, contents)
        }

        fn write_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            self.inner.write_atomic(directory, filename, contents)
        }

        fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>> {
            self.inner.read_file(directory, filename)
        }

        fn remove_file(&self, directory: &Path, filename: &str) -> io::Result<()> {
            self.inner.remove_file(directory, filename)
        }

        fn exists(&self, directory: &Path, filename: &str) -> bool {
            self.inner.exists(directory, filename)
        }
    }

    #[test]
    fn vault_init_and_unlock_with_correct_password_succeeds() {
        let dir = temp_dir();
        let password = b"correct-horse-battery-staple";

        let session = VaultSession::init(&dir, password).unwrap();
        let vault_id = session.vault_id();
        let wrap_key_id = session.dek_wrapping_key().unwrap().key_id();
        assert!(session.pqc_enabled());
        assert!(dir.join(MLKEM_STATE_FILENAME).exists());
        assert!(dir.join(MLDSA_PUBLIC_KEY_FILENAME).exists());
        assert!(session.is_unlocked());
        assert_eq!(session.manifest().unwrap().next_ino, FIRST_REGULAR_INO);
        drop(session);

        // Re-init must fail closed without overwriting
        let err = VaultSession::init(&dir, password).unwrap_err();
        assert!(matches!(err, VaultError::AlreadyExists));

        // Unlock with correct password recovers exact same vault_id and DekWrappingKey
        let unlocked = VaultSession::unlock(&dir, password).unwrap();
        assert_eq!(unlocked.vault_id(), vault_id);
        assert_eq!(unlocked.dek_wrapping_key().unwrap().key_id(), wrap_key_id);
        assert!(unlocked.is_unlocked());
        assert!(unlocked.pqc_enabled());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_vault_missing_manifest_and_corrupt_vault_are_distinguished() {
        let dir = temp_dir();

        // Missing vault.qvvt
        let err = VaultSession::unlock(&dir, b"pw").unwrap_err();
        assert!(matches!(err, VaultError::MissingVault));

        // Init, then remove manifest.qvmf -> MissingManifest
        VaultSession::init(&dir, b"pw").unwrap();
        fs::remove_file(dir.join(MANIFEST_FILENAME)).unwrap();
        let err = VaultSession::unlock(&dir, b"pw").unwrap_err();
        assert!(matches!(err, VaultError::MissingManifest));

        // Corrupt vault.qvvt -> InvalidMagic (never regenerates vault_id)
        fs::write(
            dir.join(VAULT_FILENAME),
            b"CORRUPTED_VAULT_BYTES_PADDING_PADDING_PADDING_0000",
        )
        .unwrap();
        let err = VaultSession::unlock(&dir, b"pw").unwrap_err();
        assert!(matches!(err, VaultError::InvalidMagic));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrong_password_is_rejected_and_does_not_alter_stored_files() {
        let dir = temp_dir();
        VaultSession::init(&dir, b"right-password").unwrap();

        let files_before = snapshot_stored_files(&dir).unwrap();

        let err = VaultSession::unlock(&dir, b"wrong-password").unwrap_err();
        assert!(
            matches!(&err, VaultError::AuthenticationFailed),
            "wrong password should return the public authentication error; got {err:?}"
        );
        assert_eq!(snapshot_stored_files(&dir).unwrap(), files_before);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_save_and_load_round_trip_persists_across_restart() {
        let dir = temp_dir();
        let password = b"manifest-pass";

        let mut session = VaultSession::init(&dir, password).unwrap();
        let e1 = session.register_file("alpha.txt").unwrap();
        let e2 = session.register_file("beta.bin").unwrap();
        assert_eq!(e1.ino, 2);
        assert_eq!(e2.ino, 3);
        assert_ne!(e1.file_id, e2.file_id);
        assert_eq!(session.manifest().unwrap().next_ino, 4);
        assert_eq!(session.manifest().unwrap().revision, 3);
        drop(session);

        let mut reopened = VaultSession::unlock(&dir, password).unwrap();
        let m = reopened.manifest().unwrap();
        assert_eq!(m.next_ino, 4);
        assert_eq!(m.entries.len(), 2);
        assert_eq!(m.entries[0], e1);
        assert_eq!(m.entries[1], e2);

        let removed = reopened.remove_file("alpha.txt").unwrap();
        assert_eq!(removed, e1);
        drop(reopened);

        let reopened2 = VaultSession::unlock(&dir, password).unwrap();
        let m2 = reopened2.manifest().unwrap();
        assert_eq!(m2.entries.len(), 1);
        assert_eq!(m2.entries[0], e2);
        assert_eq!(m2.next_ino, 4);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_tampering_is_rejected() {
        let dir = temp_dir();
        let password = b"tamper-pass";
        let mut session = VaultSession::init(&dir, password).unwrap();
        session.register_file("secret.txt").unwrap();
        drop(session);

        let raw = fs::read(dir.join(MANIFEST_FILENAME)).unwrap();

        // Tamper ciphertext byte
        let mut bad_ct = raw.clone();
        bad_ct[MANIFEST_HEADER_SIZE] ^= 0x01;
        fs::write(dir.join(MANIFEST_FILENAME), &bad_ct).unwrap();
        assert!(matches!(
            VaultSession::unlock(&dir, password),
            Err(VaultError::AuthenticationFailed)
        ));

        // Tamper GCM tag byte (last byte)
        let mut bad_tag = raw.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        fs::write(dir.join(MANIFEST_FILENAME), &bad_tag).unwrap();
        assert!(matches!(
            VaultSession::unlock(&dir, password),
            Err(VaultError::AuthenticationFailed)
        ));

        // Tamper record_salt (bound in AAD & HKDF)
        let mut bad_salt = raw;
        bad_salt[22] ^= 0x40;
        fs::write(dir.join(MANIFEST_FILENAME), &bad_salt).unwrap();
        assert!(matches!(
            VaultSession::unlock(&dir, password),
            Err(VaultError::AuthenticationFailed)
        ));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn duplicate_filename_and_duplicate_inode_are_rejected() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"dup-pass").unwrap();
        session.register_file("report.txt").unwrap();

        let err = session.register_file("report.txt").unwrap_err();
        assert!(matches!(err, VaultError::DuplicateFilename));

        let mut bad_manifest = session.manifest().unwrap().clone();
        bad_manifest.next_ino = 10;
        bad_manifest.entries.push(ManifestEntry {
            name: "other.txt".to_string(),
            ino: 2, // duplicates report.txt's inode 2
            file_id: [0x99; 16],
        });
        assert!(matches!(
            bad_manifest.validate(),
            Err(VaultError::DuplicateInode)
        ));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invalid_filenames_and_path_traversal_are_rejected() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"path-pass").unwrap();

        let bad_names = [
            "",
            ".",
            "..",
            "../etc/passwd",
            "dir/file.txt",
            "dir\\file.txt",
            "bad\0name.txt",
        ];
        for name in bad_names {
            let err = session.register_file(name).unwrap_err();
            assert!(
                matches!(err, VaultError::InvalidFilename),
                "expected InvalidFilename for {name:?}"
            );
        }

        let too_long = "a".repeat(MAX_MANIFEST_FILENAME_LEN + 1);
        assert!(matches!(
            session.register_file(&too_long),
            Err(VaultError::InvalidFilename)
        ));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unsupported_versions_are_rejected() {
        let dir = temp_dir();
        VaultSession::init(&dir, b"ver-pass").unwrap();

        let mut bad_manifest = fs::read(dir.join(MANIFEST_FILENAME)).unwrap();
        bad_manifest[4..6].copy_from_slice(&2_u16.to_be_bytes());
        assert!(matches!(
            EncryptedManifestRecord::from_bytes(&bad_manifest),
            Err(VaultError::UnsupportedVersion)
        ));

        let mut bad_vault = fs::read(dir.join(VAULT_FILENAME)).unwrap();
        bad_vault[4..6].copy_from_slice(&2_u16.to_be_bytes());
        assert!(matches!(
            VaultRecord::from_bytes(&bad_vault),
            Err(VaultError::UnsupportedVersion)
        ));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistence_failure_preserves_previous_manifest_and_rolls_back_memory() {
        let dir = temp_dir();
        let backend = FailWriteVaultPersistence {
            inner: AtomicVaultPersistence,
            fail_writes: AtomicBool::new(false),
        };
        let mut session = VaultSession::init_with_backend(&dir, b"io-pass", backend).unwrap();
        session.register_file("good.txt").unwrap();
        let manifest_bytes_before = fs::read(dir.join(MANIFEST_FILENAME)).unwrap();

        // Inject write_atomic failure
        session
            .persistence
            .fail_writes
            .store(true, Ordering::SeqCst);
        let err = session.register_file("should_fail.txt").unwrap_err();
        assert!(matches!(err, VaultError::Io(_)));

        // In-memory state rolled back and disk manifest remained intact
        assert_eq!(session.manifest().unwrap().entries.len(), 1);
        assert_eq!(session.manifest().unwrap().entries[0].name, "good.txt");
        assert_eq!(
            fs::read(dir.join(MANIFEST_FILENAME)).unwrap(),
            manifest_bytes_before
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lock_releases_secrets_and_debug_never_exposes_secrets() {
        let dir = temp_dir();
        let password = b"super-secret-password";
        let mut session = VaultSession::init(&dir, password).unwrap();
        session.register_file("sensitive-name.txt").unwrap();

        let debug_str = format!("{session:?}");
        assert!(!debug_str.contains("super-secret-password"));
        assert!(debug_str.contains("unlocked: true"));

        session.lock();
        assert!(!session.is_unlocked());
        assert!(session.manifest.entries.is_empty());
        assert_eq!(session.manifest.revision, 0);
        assert!(matches!(session.manifest(), Err(VaultError::VaultLocked)));
        assert!(matches!(
            session.dek_wrapping_key(),
            Err(VaultError::VaultLocked)
        ));
        assert!(matches!(
            session.save_manifest(),
            Err(VaultError::VaultLocked)
        ));
        assert!(matches!(
            session.register_file("x.txt"),
            Err(VaultError::VaultLocked)
        ));

        let locked_debug = format!("{session:?}");
        assert!(locked_debug.contains("unlocked: false"));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_sessions_detect_revision_conflict_and_preserve_monotonic_inodes() {
        let dir = temp_dir();
        let password = b"concurrent-pass";
        VaultSession::init(&dir, password).unwrap();

        let mut session_a = VaultSession::unlock(&dir, password).unwrap();
        let mut session_b = VaultSession::unlock(&dir, password).unwrap();

        let entry_a = session_a.register_file("from_a.txt").unwrap();
        assert_eq!(entry_a.ino, 2);

        // Stale session_b must fail closed with RevisionConflict and not overwrite A
        let err = session_b.register_file("from_b.txt").unwrap_err();
        assert!(matches!(err, VaultError::RevisionConflict));

        // Reconcile session_b, then register from_b.txt -> receives next monotonic inode 3
        session_b.reload_manifest().unwrap();
        let entry_b = session_b.register_file("from_b.txt").unwrap();
        assert_eq!(entry_b.ino, 3);
        assert_ne!(entry_a.file_id, entry_b.file_id);

        let verify = VaultSession::unlock(&dir, password).unwrap();
        let m = verify.manifest().unwrap();
        assert_eq!(m.entries.len(), 2);
        assert_eq!(m.entries[0].name, "from_a.txt");
        assert_eq!(m.entries[1].name, "from_b.txt");
        assert_eq!(m.next_ino, 4);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn post_rename_sync_failure_requires_reconciliation_before_next_write() {
        let dir = temp_dir();
        let password = b"reconcile-pass";
        let backend = PostRenameSyncFailPersistence {
            inner: AtomicVaultPersistence,
            fail_after_rename: AtomicBool::new(false),
        };
        let mut session = VaultSession::init_with_backend(&dir, password, backend).unwrap();
        session.register_file("initial.txt").unwrap();

        // Inject failure AFTER atomic rename updated manifest.qvmf on disk
        session
            .persistence
            .fail_after_rename
            .store(true, Ordering::SeqCst);
        let err = session.register_file("post_rename.txt").unwrap_err();
        assert!(matches!(err, VaultError::Io(_)));
        assert!(session.needs_reconciliation());

        // Subsequent writes must be refused until reload_manifest() reconciles state
        assert!(matches!(
            session.register_file("blocked.txt"),
            Err(VaultError::ReconciliationRequired)
        ));
        assert!(matches!(
            session.save_manifest(),
            Err(VaultError::ReconciliationRequired)
        ));

        // Corrupt manifest temporarily -> failed reconciliation keeps session fail-closed
        let valid_disk = fs::read(dir.join(MANIFEST_FILENAME)).unwrap();
        fs::write(dir.join(MANIFEST_FILENAME), b"BROKEN").unwrap();
        assert!(session.reload_manifest().is_err());
        assert!(session.needs_reconciliation());

        // Restore valid disk manifest -> reload succeeds with actual disk revision & clears flag
        fs::write(dir.join(MANIFEST_FILENAME), &valid_disk).unwrap();
        session.reload_manifest().unwrap();
        assert!(!session.needs_reconciliation());
        assert_eq!(session.manifest().unwrap().entries.len(), 2);
        assert_eq!(
            session.manifest().unwrap().entries[1].name,
            "post_rename.txt"
        );

        // Disable failure injection and verify session is usable again
        session
            .persistence
            .fail_after_rename
            .store(false, Ordering::SeqCst);
        let next = session.register_file("after_reconcile.txt").unwrap();
        assert_eq!(next.ino, 4);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn partial_init_failure_cleans_up_orphaned_vault_and_concurrent_init_is_safe() {
        let dir = temp_dir();
        let password = b"init-recovery-pass";

        let failing_backend = FailManifestCreatePersistence {
            inner: AtomicVaultPersistence,
            fail_manifest: AtomicBool::new(true),
        };
        let err = VaultSession::init_with_backend(&dir, password, failing_backend).unwrap_err();
        assert!(matches!(err, VaultError::Io(_)));
        assert!(!dir.join(VAULT_FILENAME).exists());
        assert!(!dir.join(MANIFEST_FILENAME).exists());
        assert!(!dir.join(MLKEM_STATE_FILENAME).exists());
        assert!(
            !dir.join(crate::key_manager::MLKEM_PRIVATE_KEY_FILENAME)
                .exists()
        );

        // Subsequent clean init succeeds deterministically
        let session = VaultSession::init(&dir, password).unwrap();
        assert!(dir.join(VAULT_FILENAME).exists());
        assert!(dir.join(MANIFEST_FILENAME).exists());
        drop(session);

        // Concurrent initialization attempts: only 1 succeeds, others get AlreadyExists
        let dir2 = temp_dir();
        let dir2_arc = std::sync::Arc::new(dir2.clone());
        let mut handles = Vec::new();
        for _ in 0..4 {
            let d = std::sync::Arc::clone(&dir2_arc);
            handles.push(std::thread::spawn(move || {
                VaultSession::init(&d, b"race-pass").is_ok()
            }));
        }
        let winners: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&ok| ok)
            .count();
        assert_eq!(winners, 1);

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn remove_file_returns_entry_not_found_for_missing_valid_filename() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"remove-pass").unwrap();

        let err = session.remove_file("does_not_exist.txt").unwrap_err();
        assert!(matches!(err, VaultError::EntryNotFound));

        // Invalid path-traversal names still return InvalidFilename
        let err = session.remove_file("../bad.txt").unwrap_err();
        assert!(matches!(err, VaultError::InvalidFilename));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_empty_vault_can_enable_pqc_without_overwriting_data() {
        let dir = temp_dir();
        let password = b"legacy-upgrade-pass";
        VaultSession::init(&dir, password).unwrap();
        remove_pqc_key_files(&dir);

        let mut session = VaultSession::unlock(&dir, password).unwrap();
        assert!(!session.pqc_enabled());
        session.enable_pqc(password).unwrap();
        assert!(session.pqc_enabled());
        drop(session);

        let reopened = VaultSession::unlock(&dir, password).unwrap();
        assert!(reopened.pqc_enabled());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cross_process_manifest_locking_prevents_silent_overwrites() {
        let dir = temp_dir();
        let password = b"cross-proc-pass";
        VaultSession::init(&dir, password).unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut procs = Vec::new();
        for idx in 0..4 {
            let child = std::process::Command::new(&exe)
                .arg("--exact")
                .arg("vault::tests::cross_process_manifest_worker")
                .arg("--nocapture")
                .env("QV_VAULT_TEST_DIR", &dir)
                .env("QV_VAULT_TEST_IDX", idx.to_string())
                .spawn()
                .unwrap();
            procs.push(child);
        }
        for child in procs {
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "worker failed: {:?}", out);
        }

        let final_session = VaultSession::unlock(&dir, password).unwrap();
        let m = final_session.manifest().unwrap();
        assert_eq!(m.entries.len(), 4);
        let inos: HashSet<u64> = m.entries.iter().map(|e| e.ino).collect();
        assert_eq!(inos.len(), 4);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cross_process_manifest_worker() {
        let Ok(dir) = std::env::var("QV_VAULT_TEST_DIR") else {
            return;
        };
        let idx = std::env::var("QV_VAULT_TEST_IDX").unwrap();
        let name = format!("proc_{idx}.txt");
        let dir_path = PathBuf::from(dir);

        loop {
            let mut session = VaultSession::unlock(&dir_path, b"cross-proc-pass").unwrap();
            match session.register_file(&name) {
                Ok(_) => break,
                Err(VaultError::RevisionConflict) => continue,
                Err(err) => panic!("unexpected error in worker: {err}"),
            }
        }
    }
}
