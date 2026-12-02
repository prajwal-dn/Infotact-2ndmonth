//! Per-file Data Encryption Key (DEK) generation, wrapping, persistence, and recovery.
//!
//! Each file receives an independent, cryptographically random 256-bit DEK stored
//! in `SecretBytes` (zeroized on drop, redacted in `Debug`). DEKs are wrapped with
//! AES-256-GCM using an HKDF-derived `KeyPurpose::DekWrapping` key and nonces
//! obtained exclusively from `NonceAllocator` under `NonceDomain::DekWrapping`.
//!
//! # Security Boundaries
//!
//! - Wrapped DEK persistence does NOT provide encrypted filesystem storage or
//!   file-chunk encryption (which will be implemented in a subsequent milestone).
//! - Cross-process nonce allocation safety relies on Unix `flock(LOCK_EX)` in
//!   `crate::nonce`; non-Unix targets do not provide equivalent OS-level locking.

use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::key_manager::{
    AES_GCM_NONCE_LEN, DERIVED_KEY_LEN, KeyDerivationError, KeyPurpose, MIN_CIPHERTEXT_LEN,
    SecretBytes, derive_subkey, random_bytes,
};
use crate::nonce::{NonceAllocator, NonceDomain, NonceError, NoncePersistence};
use crate::storage;

pub const DEK_LEN: usize = 32;
pub const WRAPPED_DEK_MAGIC: &[u8; 4] = b"QVDK";
pub const WRAPPED_DEK_VERSION: u16 = 1;
pub const WRAPPED_DEK_HEADER_SIZE: usize = 72;
pub const WRAPPED_DEK_CIPHERTEXT_LEN: usize = DEK_LEN + MIN_CIPHERTEXT_LEN; // 48 bytes
pub const MAX_WRAPPED_DEK_RECORD_SIZE: usize = 1024;

/// Purpose identifier stored in `.qvdk` records and bound into AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DekWrappingPurpose {
    DekWrapping = 1,
}

impl DekWrappingPurpose {
    pub fn to_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(value: u8) -> Result<Self, DekError> {
        match value {
            1 => Ok(Self::DekWrapping),
            _ => Err(DekError::UnsupportedPurpose),
        }
    }

    pub fn aad_label(self) -> &'static [u8] {
        match self {
            Self::DekWrapping => b"QuantumVault/v1/dek-wrapping",
        }
    }
}

/// Symmetric cipher algorithm identifier stored in `.qvdk` records and bound into AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DekWrappingAlgorithm {
    Aes256Gcm = 1,
}

impl DekWrappingAlgorithm {
    pub fn to_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(value: u8) -> Result<Self, DekError> {
        match value {
            1 => Ok(Self::Aes256Gcm),
            _ => Err(DekError::UnsupportedAlgorithm),
        }
    }

    pub fn aad_label(self) -> &'static [u8] {
        match self {
            Self::Aes256Gcm => b"aes-256-gcm",
        }
    }
}

/// A 256-bit per-file Data Encryption Key backed by `SecretBytes`.
///
/// The underlying key material is zeroized on drop and redacted in `Debug` output.
pub struct DataEncryptionKey {
    secret: SecretBytes,
}

impl DataEncryptionKey {
    /// Generates a fresh, cryptographically random 256-bit DEK via the OS RNG.
    pub fn generate() -> Result<Self, DekError> {
        let secret = random_bytes(DEK_LEN).map_err(DekError::Random)?;
        Ok(Self { secret })
    }

    /// Wraps an existing `SecretBytes` buffer after validating its exact 256-bit length.
    pub fn from_secret_bytes(secret: SecretBytes) -> Result<Self, DekError> {
        if secret.len() != DEK_LEN {
            return Err(DekError::InvalidDekLength);
        }
        Ok(Self { secret })
    }

    /// Exposes the raw 32-byte DEK slice for cryptographic operations.
    pub fn expose(&self) -> &[u8] {
        self.secret.expose()
    }

    /// Returns the DEK length in bytes (always `DEK_LEN`).
    pub fn len(&self) -> usize {
        self.secret.len()
    }

    /// Returns `false` because a valid DEK is always 32 bytes.
    pub fn is_empty(&self) -> bool {
        self.secret.is_empty()
    }

    /// Computes a deterministic, non-secret 128-bit key identifier from this DEK's
    /// actual key material using a domain-separated SHA-256 hash.
    pub fn key_id(&self) -> [u8; 16] {
        let mut hasher = Sha256::new();
        hasher.update(b"QuantumVault/v1/dek-key-id");
        hasher.update(self.secret.expose());
        let digest = hasher.finalize();
        let mut key_id = [0_u8; 16];
        key_id.copy_from_slice(&digest[..16]);
        if key_id.iter().all(|&b| b == 0) {
            key_id[0] = 1;
        }
        key_id
    }
}

impl fmt::Debug for DataEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DataEncryptionKey([REDACTED; {} bytes])", self.len())
    }
}

/// An HKDF-derived 256-bit key dedicated to wrapping and unwrapping per-file DEKs.
///
/// Carries a deterministic, non-secret 128-bit `key_id` fingerprint derived from
/// the wrapping key material so callers cannot bind a mismatched key identifier.
pub struct DekWrappingKey {
    secret: SecretBytes,
    key_id: [u8; 16],
}

impl DekWrappingKey {
    /// Computes a deterministic, one-way 128-bit key identifier from wrapping key bytes.
    fn derive_key_id(secret: &[u8]) -> [u8; 16] {
        let mut hasher = Sha256::new();
        hasher.update(b"QuantumVault/v1/wrapping-key-id");
        hasher.update(secret);
        let digest = hasher.finalize();
        let mut key_id = [0_u8; 16];
        key_id.copy_from_slice(&digest[..16]);
        if key_id.iter().all(|&b| b == 0) {
            key_id[0] = 1;
        }
        key_id
    }

    /// Derives a purpose-separated DEK-wrapping key from `vault_master_secret`
    /// and `salt` using HKDF-SHA-256 with `KeyPurpose::DekWrapping`.
    pub fn derive(vault_master_secret: &[u8], salt: &[u8]) -> Result<Self, DekError> {
        let secret = derive_subkey(vault_master_secret, salt, KeyPurpose::DekWrapping)?;
        Self::from_secret_bytes(secret)
    }

    /// Constructs a `DekWrappingKey` from an existing 32-byte `SecretBytes`
    /// derived under `KeyPurpose::DekWrapping`.
    pub fn from_secret_bytes(secret: SecretBytes) -> Result<Self, DekError> {
        if secret.len() != DERIVED_KEY_LEN {
            return Err(DekError::InvalidWrappingKeyLength);
        }
        let key_id = Self::derive_key_id(secret.expose());
        Ok(Self { secret, key_id })
    }

    /// Returns the deterministic 128-bit key identifier bound to this wrapping key.
    pub fn key_id(&self) -> [u8; 16] {
        self.key_id
    }

    /// Exposes the raw 32-byte wrapping key for AES-256-GCM operations.
    pub fn expose(&self) -> &[u8] {
        self.secret.expose()
    }
}

impl fmt::Debug for DekWrappingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DekWrappingKey([REDACTED; {} bytes])", self.secret.len())
    }
}

/// Versioned persistent record containing an AES-256-GCM wrapped per-file DEK (`.qvdk`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedDekRecord {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub file_id: [u8; 16],
    pub wrapping_key_id: [u8; 16],
    pub purpose: DekWrappingPurpose,
    pub algorithm: DekWrappingAlgorithm,
    pub nonce: [u8; AES_GCM_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl WrappedDekRecord {
    /// Serializes the wrapped DEK record into the `.qvdk` binary format.
    ///
    /// Binary layout (72-byte header + ciphertext):
    /// - `[0..4]`   Magic: `b"QVDK"`
    /// - `[4..6]`   Format version: `u16` (big-endian)
    /// - `[6..22]`  Vault ID: 16 bytes
    /// - `[22..38]` File ID: 16 bytes
    /// - `[38..54]` Wrapping Key ID: 16 bytes
    /// - `[54..55]` Purpose: `u8` (`1 = DekWrapping`)
    /// - `[55..56]` Algorithm: `u8` (`1 = Aes256Gcm`)
    /// - `[56..68]` AES-GCM Nonce: 12 bytes
    /// - `[68..72]` Ciphertext length: `u32` (big-endian)
    /// - `[72..]`   Ciphertext + 16-byte GCM authentication tag
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(WRAPPED_DEK_HEADER_SIZE + self.ciphertext.len());
        bytes.extend_from_slice(WRAPPED_DEK_MAGIC);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.vault_id);
        bytes.extend_from_slice(&self.file_id);
        bytes.extend_from_slice(&self.wrapping_key_id);
        bytes.push(self.purpose.to_byte());
        bytes.push(self.algorithm.to_byte());
        bytes.extend_from_slice(&self.nonce);
        let ct_len = self.ciphertext.len() as u32;
        bytes.extend_from_slice(&ct_len.to_be_bytes());
        bytes.extend_from_slice(&self.ciphertext);
        bytes
    }

    /// Alias for `to_bytes`.
    pub fn serialize(&self) -> Vec<u8> {
        self.to_bytes()
    }

    /// Deserializes and strictly validates a `.qvdk` wrapped DEK record.
    /// Never panics on malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DekError> {
        if bytes.len() > MAX_WRAPPED_DEK_RECORD_SIZE {
            return Err(DekError::OversizedRecord);
        }

        if bytes.len() < WRAPPED_DEK_HEADER_SIZE {
            return Err(DekError::TruncatedHeader);
        }

        if &bytes[0..4] != WRAPPED_DEK_MAGIC {
            return Err(DekError::InvalidMagic);
        }

        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != WRAPPED_DEK_VERSION {
            return Err(DekError::UnsupportedVersion);
        }

        let mut vault_id = [0_u8; 16];
        vault_id.copy_from_slice(&bytes[6..22]);
        validate_identifier(&vault_id)?;

        let mut file_id = [0_u8; 16];
        file_id.copy_from_slice(&bytes[22..38]);
        validate_identifier(&file_id)?;

        let mut wrapping_key_id = [0_u8; 16];
        wrapping_key_id.copy_from_slice(&bytes[38..54]);
        validate_identifier(&wrapping_key_id)?;

        let purpose = DekWrappingPurpose::from_byte(bytes[54])?;
        let algorithm = DekWrappingAlgorithm::from_byte(bytes[55])?;

        let mut nonce = [0_u8; AES_GCM_NONCE_LEN];
        nonce.copy_from_slice(&bytes[56..68]);

        let ciphertext_len =
            u32::from_be_bytes([bytes[68], bytes[69], bytes[70], bytes[71]]) as usize;

        if ciphertext_len != WRAPPED_DEK_CIPHERTEXT_LEN {
            return Err(DekError::InvalidCiphertextLength);
        }

        let remaining_len = bytes.len() - WRAPPED_DEK_HEADER_SIZE;
        if remaining_len < ciphertext_len {
            return Err(DekError::TruncatedCiphertext);
        }
        if remaining_len > ciphertext_len {
            return Err(DekError::InvalidCiphertextLength);
        }

        let ciphertext = bytes[WRAPPED_DEK_HEADER_SIZE..].to_vec();

        Ok(Self {
            version,
            vault_id,
            file_id,
            wrapping_key_id,
            purpose,
            algorithm,
            nonce,
            ciphertext,
        })
    }

    /// Alias for `from_bytes`.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, DekError> {
        Self::from_bytes(bytes)
    }
}

/// Validates that a 128-bit identifier (vault, file, or wrapping key) is non-zero.
fn validate_identifier(id: &[u8; 16]) -> Result<(), DekError> {
    if id.iter().all(|&b| b == 0) {
        return Err(DekError::InvalidIdentifier);
    }
    Ok(())
}

/// Checks that a wrapped DEK filename is a single normal path component.
fn validate_filename(filename: &str) -> Result<(), DekError> {
    let path = Path::new(filename);
    let mut components = path.components();

    match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) if name == filename && !filename.is_empty() => Ok(()),
        _ => Err(DekError::InvalidFilename),
    }
}

/// Constructs deterministic Associated Authenticated Data (AAD) for DEK wrapping.
///
/// Binds format version, vault ID, file ID, wrapping key ID (record identity),
/// wrapping purpose, and algorithm.
fn wrapped_dek_aad(
    version: u16,
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    wrapping_key_id: &[u8; 16],
    purpose: DekWrappingPurpose,
    algorithm: DekWrappingAlgorithm,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    aad.extend_from_slice(b"QuantumVault/wrapped-dek/");
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(file_id);
    aad.extend_from_slice(wrapping_key_id);
    aad.extend_from_slice(purpose.aad_label());
    aad.push(b'/');
    aad.extend_from_slice(algorithm.aad_label());
    aad
}

/// Wraps a per-file DEK using AES-256-GCM with a nonce durably allocated from
/// `NonceAllocator` under `NonceDomain::DekWrapping`.
pub fn wrap_dek<P: NoncePersistence>(
    wrapping_key: &DekWrappingKey,
    nonce_allocator: &NonceAllocator<P>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    wrapping_key_id: [u8; 16],
    dek: &DataEncryptionKey,
) -> Result<WrappedDekRecord, DekError> {
    validate_identifier(&vault_id)?;
    validate_identifier(&file_id)?;
    validate_identifier(&wrapping_key_id)?;

    if wrapping_key.key_id() != wrapping_key_id {
        return Err(DekError::WrappingKeyIdMismatch);
    }

    if nonce_allocator.domain()? != NonceDomain::DekWrapping {
        return Err(DekError::InvalidNonceDomain);
    }
    if nonce_allocator.vault_id()? != vault_id {
        return Err(DekError::VaultIdMismatch);
    }
    if nonce_allocator.key_id()? != wrapping_key_id {
        return Err(DekError::WrappingKeyIdMismatch);
    }

    let allocated_nonce = nonce_allocator.allocate_nonce()?;

    let cipher =
        Aes256Gcm::new_from_slice(wrapping_key.expose()).map_err(|_| DekError::InvalidKey)?;
    let aad = wrapped_dek_aad(
        WRAPPED_DEK_VERSION,
        &vault_id,
        &file_id,
        &wrapping_key_id,
        DekWrappingPurpose::DekWrapping,
        DekWrappingAlgorithm::Aes256Gcm,
    );
    let nonce = Nonce::from_slice(&allocated_nonce.bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: dek.expose(),
                aad: &aad,
            },
        )
        .map_err(|_| DekError::Encryption)?;

    Ok(WrappedDekRecord {
        version: WRAPPED_DEK_VERSION,
        vault_id,
        file_id,
        wrapping_key_id,
        purpose: DekWrappingPurpose::DekWrapping,
        algorithm: DekWrappingAlgorithm::Aes256Gcm,
        nonce: allocated_nonce.bytes,
        ciphertext,
    })
}

/// Authenticates and decrypts a `WrappedDekRecord`, returning the recovered `DataEncryptionKey`.
///
/// Fails closed if any identity, format field, or AES-GCM authentication tag mismatches.
pub fn unwrap_dek(
    wrapping_key: &DekWrappingKey,
    expected_vault_id: &[u8; 16],
    expected_file_id: &[u8; 16],
    expected_wrapping_key_id: &[u8; 16],
    record: &WrappedDekRecord,
) -> Result<DataEncryptionKey, DekError> {
    validate_identifier(expected_vault_id)?;
    validate_identifier(expected_file_id)?;
    validate_identifier(expected_wrapping_key_id)?;

    if wrapping_key.key_id() != *expected_wrapping_key_id {
        return Err(DekError::WrappingKeyIdMismatch);
    }

    if record.version != WRAPPED_DEK_VERSION {
        return Err(DekError::UnsupportedVersion);
    }
    if &record.vault_id != expected_vault_id {
        return Err(DekError::VaultIdMismatch);
    }
    if &record.file_id != expected_file_id {
        return Err(DekError::FileIdMismatch);
    }
    if &record.wrapping_key_id != expected_wrapping_key_id {
        return Err(DekError::WrappingKeyIdMismatch);
    }
    if record.ciphertext.len() != WRAPPED_DEK_CIPHERTEXT_LEN {
        return Err(DekError::InvalidCiphertextLength);
    }

    let cipher =
        Aes256Gcm::new_from_slice(wrapping_key.expose()).map_err(|_| DekError::InvalidKey)?;
    let aad = wrapped_dek_aad(
        record.version,
        &record.vault_id,
        &record.file_id,
        &record.wrapping_key_id,
        record.purpose,
        record.algorithm,
    );
    let nonce = Nonce::from_slice(&record.nonce);

    let mut plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &record.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| DekError::Authentication)?;

    if plaintext.len() != DEK_LEN {
        plaintext.zeroize();
        return Err(DekError::InvalidDekLength);
    }

    DataEncryptionKey::from_secret_bytes(SecretBytes::new(plaintext))
}

/// Persistence backend abstraction for wrapped DEK records.
///
/// The production backend delegates to `crate::storage::atomic_create_new`
/// (for create-only initial records) and `crate::storage::atomic_write`
/// (for explicit record replacement).
/// Abstracted as a trait to allow deterministic atomic-write failure testing.
pub trait DekPersistence: Send + Sync {
    fn create_new_atomic(
        &self,
        directory: &Path,
        filename: &str,
        contents: &[u8],
    ) -> io::Result<()>;
    fn write_atomic(&self, directory: &Path, filename: &str, contents: &[u8]) -> io::Result<()>;
    fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>>;
    fn exists(&self, directory: &Path, filename: &str) -> bool;
}

/// Production persistence backend using `crate::storage`.
#[derive(Debug, Default, Clone, Copy)]
pub struct AtomicDekPersistence;

impl DekPersistence for AtomicDekPersistence {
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

    fn exists(&self, directory: &Path, filename: &str) -> bool {
        directory.join(filename).exists()
    }
}

/// Saves a brand-new wrapped DEK record using atomic create-new semantics (`0600` on Unix).
///
/// Fails closed with `DekError::RecordAlreadyExists` if a record already exists at
/// `directory/filename` (including under concurrent creation races), preventing silent
/// regeneration or overwriting of an existing file's DEK.
pub fn save_new_wrapped_dek_record(
    directory: &Path,
    filename: &str,
    record: &WrappedDekRecord,
) -> Result<(), DekError> {
    save_new_wrapped_dek_record_with_backend(directory, filename, record, &AtomicDekPersistence)
}

/// Saves a brand-new wrapped DEK record using an explicit `DekPersistence` backend.
pub fn save_new_wrapped_dek_record_with_backend<D: DekPersistence>(
    directory: &Path,
    filename: &str,
    record: &WrappedDekRecord,
    persistence: &D,
) -> Result<(), DekError> {
    validate_filename(filename)?;
    if persistence.exists(directory, filename) {
        return Err(DekError::RecordAlreadyExists);
    }
    let bytes = record.to_bytes();
    persistence
        .create_new_atomic(directory, filename, &bytes)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                DekError::RecordAlreadyExists
            } else {
                DekError::Io(err)
            }
        })
}

/// Atomically replaces an existing wrapped DEK record (e.g., during explicit key rotation).
pub fn replace_wrapped_dek_record(
    directory: &Path,
    filename: &str,
    record: &WrappedDekRecord,
) -> Result<(), DekError> {
    validate_filename(filename)?;
    let bytes = record.to_bytes();
    AtomicDekPersistence
        .write_atomic(directory, filename, &bytes)
        .map_err(DekError::Io)
}

/// Generates a fresh per-file DEK, wraps it using `nonce_allocator`, and atomically
/// persists the wrapped record to `directory/filename`.
///
/// Fails closed with `DekError::RecordAlreadyExists` if `directory/filename` already
/// exists *before* allocating a nonce or generating a DEK.
pub fn generate_and_save_file_dek<P: NoncePersistence>(
    directory: &Path,
    filename: &str,
    wrapping_key: &DekWrappingKey,
    nonce_allocator: &NonceAllocator<P>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    wrapping_key_id: [u8; 16],
) -> Result<(DataEncryptionKey, WrappedDekRecord), DekError> {
    generate_and_save_file_dek_with_backend(
        directory,
        filename,
        wrapping_key,
        nonce_allocator,
        vault_id,
        file_id,
        wrapping_key_id,
        &AtomicDekPersistence,
    )
}

/// Generates, wraps, and persists a new file DEK using an explicit `DekPersistence` backend.
#[allow(clippy::too_many_arguments)]
pub fn generate_and_save_file_dek_with_backend<P: NoncePersistence, D: DekPersistence>(
    directory: &Path,
    filename: &str,
    wrapping_key: &DekWrappingKey,
    nonce_allocator: &NonceAllocator<P>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    wrapping_key_id: [u8; 16],
    dek_persistence: &D,
) -> Result<(DataEncryptionKey, WrappedDekRecord), DekError> {
    validate_filename(filename)?;
    if dek_persistence.exists(directory, filename) {
        return Err(DekError::RecordAlreadyExists);
    }

    let dek = DataEncryptionKey::generate()?;
    let record = wrap_dek(
        wrapping_key,
        nonce_allocator,
        vault_id,
        file_id,
        wrapping_key_id,
        &dek,
    )?;
    save_new_wrapped_dek_record_with_backend(directory, filename, &record, dek_persistence)?;
    Ok((dek, record))
}

/// Loads and validates a `.qvdk` wrapped DEK record from disk.
pub fn load_wrapped_dek_record(
    directory: &Path,
    filename: &str,
) -> Result<WrappedDekRecord, DekError> {
    load_wrapped_dek_record_with_backend(directory, filename, &AtomicDekPersistence)
}

/// Loads and validates a `.qvdk` wrapped DEK record using an explicit `DekPersistence` backend.
pub fn load_wrapped_dek_record_with_backend<D: DekPersistence>(
    directory: &Path,
    filename: &str,
    persistence: &D,
) -> Result<WrappedDekRecord, DekError> {
    validate_filename(filename)?;
    let bytes = persistence
        .read_file(directory, filename)
        .map_err(DekError::from)?;
    WrappedDekRecord::from_bytes(&bytes)
}

/// Loads a `.qvdk` record from disk, validates all metadata, and unwraps the DEK.
pub fn load_and_unwrap_dek(
    directory: &Path,
    filename: &str,
    wrapping_key: &DekWrappingKey,
    expected_vault_id: &[u8; 16],
    expected_file_id: &[u8; 16],
    expected_wrapping_key_id: &[u8; 16],
) -> Result<DataEncryptionKey, DekError> {
    let record = load_wrapped_dek_record(directory, filename)?;
    unwrap_dek(
        wrapping_key,
        expected_vault_id,
        expected_file_id,
        expected_wrapping_key_id,
        &record,
    )
}

/// Errors returned by DEK generation, wrapping, persistence, and recovery operations.
#[derive(Debug)]
pub enum DekError {
    InvalidDekLength,
    InvalidWrappingKeyLength,
    InvalidIdentifier,
    InvalidFilename,
    InvalidKey,
    InvalidNonceDomain,
    Encryption,
    Authentication,
    UnsupportedVersion,
    UnsupportedPurpose,
    UnsupportedAlgorithm,
    VaultIdMismatch,
    FileIdMismatch,
    WrappingKeyIdMismatch,
    InvalidMagic,
    TruncatedHeader,
    TruncatedCiphertext,
    InvalidCiphertextLength,
    OversizedRecord,
    MissingRecord,
    RecordAlreadyExists,
    Random(getrandom::Error),
    Derivation(KeyDerivationError),
    Nonce(NonceError),
    Io(io::Error),
}

impl From<KeyDerivationError> for DekError {
    fn from(error: KeyDerivationError) -> Self {
        Self::Derivation(error)
    }
}

impl From<NonceError> for DekError {
    fn from(error: NonceError) -> Self {
        Self::Nonce(error)
    }
}

impl From<io::Error> for DekError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::NotFound {
            Self::MissingRecord
        } else {
            Self::Io(error)
        }
    }
}

impl fmt::Display for DekError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDekLength => write!(f, "invalid DEK length (expected 32 bytes)"),
            Self::InvalidWrappingKeyLength => {
                write!(f, "invalid DEK wrapping key length (expected 32 bytes)")
            }
            Self::InvalidIdentifier => write!(f, "invalid zero identifier in DEK metadata"),
            Self::InvalidFilename => write!(f, "invalid wrapped DEK record filename"),
            Self::InvalidKey => write!(f, "invalid AES-256-GCM key length"),
            Self::InvalidNonceDomain => {
                write!(f, "nonce allocator domain must be NonceDomain::DekWrapping")
            }
            Self::Encryption => write!(f, "DEK wrapping encryption failed"),
            Self::Authentication => {
                write!(
                    f,
                    "DEK authentication failed (wrong wrapping key or modified record)"
                )
            }
            Self::UnsupportedVersion => write!(f, "unsupported wrapped DEK format version"),
            Self::UnsupportedPurpose => write!(f, "unsupported DEK wrapping purpose"),
            Self::UnsupportedAlgorithm => write!(f, "unsupported DEK wrapping algorithm"),
            Self::VaultIdMismatch => write!(f, "wrapped DEK vault identifier mismatch"),
            Self::FileIdMismatch => write!(f, "wrapped DEK file identifier mismatch"),
            Self::WrappingKeyIdMismatch => {
                write!(f, "wrapped DEK wrapping key identifier mismatch")
            }
            Self::InvalidMagic => write!(f, "invalid magic bytes in wrapped DEK record"),
            Self::TruncatedHeader => write!(f, "wrapped DEK record header is truncated"),
            Self::TruncatedCiphertext => write!(f, "wrapped DEK ciphertext is truncated"),
            Self::InvalidCiphertextLength => {
                write!(f, "invalid or inconsistent wrapped DEK ciphertext length")
            }
            Self::OversizedRecord => {
                write!(f, "wrapped DEK record exceeds maximum allowed size")
            }
            Self::MissingRecord => write!(f, "wrapped DEK record file not found"),
            Self::RecordAlreadyExists => {
                write!(
                    f,
                    "wrapped DEK record already exists; refusing to regenerate"
                )
            }
            Self::Random(e) => write!(f, "secure random generation failed: {}", e),
            Self::Derivation(e) => write!(f, "key derivation error: {}", e),
            Self::Nonce(e) => write!(f, "nonce allocation error: {}", e),
            Self::Io(e) => write!(f, "I/O error during DEK persistence: {}", e),
        }
    }
}

impl Error for DekError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Derivation(e) => Some(e),
            Self::Nonce(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonce::{AtomicFilePersistence, FileLockGuard};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    fn test_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_vault_id() -> [u8; 16] {
        [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x01,
        ]
    }

    fn sample_file_id(tag: u8) -> [u8; 16] {
        [tag; 16]
    }

    fn sample_wrapping_key(secret_byte: u8) -> DekWrappingKey {
        let master = [secret_byte; 32];
        let salt = [0x42; 16];
        DekWrappingKey::derive(&master, &salt).unwrap()
    }

    fn sample_wrapping_key_id() -> [u8; 16] {
        // Matches `sample_wrapping_key(0x7A)` unless overridden by `key.key_id()`.
        sample_wrapping_key(0x7A).key_id()
    }

    struct FailingDekPersistence {
        fail_write: AtomicBool,
    }

    impl FailingDekPersistence {
        fn new(fail_write: bool) -> Self {
            Self {
                fail_write: AtomicBool::new(fail_write),
            }
        }
    }

    impl DekPersistence for FailingDekPersistence {
        fn create_new_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            if self.fail_write.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected atomic persistence failure"));
            }
            AtomicDekPersistence.create_new_atomic(directory, filename, contents)
        }

        fn write_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            if self.fail_write.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected atomic persistence failure"));
            }
            AtomicDekPersistence.write_atomic(directory, filename, contents)
        }

        fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>> {
            AtomicDekPersistence.read_file(directory, filename)
        }

        fn exists(&self, directory: &Path, filename: &str) -> bool {
            AtomicDekPersistence.exists(directory, filename)
        }
    }

    struct FailingNoncePersistence {
        fail_write: Arc<AtomicBool>,
    }

    impl NoncePersistence for FailingNoncePersistence {
        fn acquire_lock(&self, directory: &Path, filename: &str) -> io::Result<FileLockGuard> {
            AtomicFilePersistence.acquire_lock(directory, filename)
        }

        fn write_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            if self.fail_write.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected nonce persistence failure"));
            }
            AtomicFilePersistence.write_atomic(directory, filename, contents)
        }

        fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>> {
            AtomicFilePersistence.read_file(directory, filename)
        }

        fn exists(&self, directory: &Path, filename: &str) -> bool {
            AtomicFilePersistence.exists(directory, filename)
        }
    }

    #[test]
    fn dek_generation_produces_32_byte_non_zero_random_key_and_redacts_debug() {
        let dek = DataEncryptionKey::generate().unwrap();
        assert_eq!(dek.len(), DEK_LEN);
        assert!(!dek.is_empty());
        assert_ne!(dek.expose(), &[0_u8; DEK_LEN]);

        let debug_str = format!("{:?}", dek);
        assert!(debug_str.contains("REDACTED"));
        assert!(!debug_str.contains(&format!("{:02x}", dek.expose()[0])));
    }

    #[test]
    fn independent_files_receive_independent_deks() {
        let dek1 = DataEncryptionKey::generate().unwrap();
        let dek2 = DataEncryptionKey::generate().unwrap();
        assert_ne!(dek1.expose(), dek2.expose());
    }

    #[test]
    fn wrap_and_unwrap_dek_round_trip_and_uses_nonce_allocator() {
        let dir = test_temp_dir("qv-dek-wrap");
        let vault_id = sample_vault_id();
        let wrap_id = sample_wrapping_key_id();
        let file_id = sample_file_id(0x01);
        let wrapping_key = sample_wrapping_key(0x7A);

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();
        assert_eq!(allocator.next_counter().unwrap(), 0);

        let dek = DataEncryptionKey::generate().unwrap();
        let record = wrap_dek(&wrapping_key, &allocator, vault_id, file_id, wrap_id, &dek).unwrap();

        // Nonce allocator must have advanced monotonically from 0 to 1.
        assert_eq!(allocator.next_counter().unwrap(), 1);
        assert_eq!(
            &record.nonce[..4],
            &allocator.nonce_prefix().unwrap(),
            "record nonce must carry the allocator's 32-bit prefix"
        );
        assert_eq!(
            u64::from_be_bytes(record.nonce[4..12].try_into().unwrap()),
            0,
            "first allocated nonce counter must be 0"
        );

        let recovered = unwrap_dek(&wrapping_key, &vault_id, &file_id, &wrap_id, &record).unwrap();
        assert_eq!(recovered.expose(), dek.expose());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn save_and_recover_across_allocator_recreation_and_restart() {
        let dir = test_temp_dir("qv-dek-restart");
        let vault_id = sample_vault_id();
        let wrapping_key = sample_wrapping_key(0x55);
        let wrap_id = wrapping_key.key_id();

        let dek1_bytes = {
            let allocator = NonceAllocator::init_new(
                &dir,
                "dek_wrapping.qvnc",
                vault_id,
                wrap_id,
                NonceDomain::DekWrapping,
            )
            .unwrap();
            let (dek1, _) = generate_and_save_file_dek(
                &dir,
                "file1.qvdk",
                &wrapping_key,
                &allocator,
                vault_id,
                sample_file_id(0x11),
                wrap_id,
            )
            .unwrap();
            dek1.expose().to_vec()
        };

        // Recreate allocator (simulating process restart) and wrap a second file DEK.
        let allocator2 = NonceAllocator::open(
            &dir,
            "dek_wrapping.qvnc",
            &vault_id,
            &wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();
        assert_eq!(allocator2.next_counter().unwrap(), 1);

        let (dek2, record2) = generate_and_save_file_dek(
            &dir,
            "file2.qvdk",
            &wrapping_key,
            &allocator2,
            vault_id,
            sample_file_id(0x22),
            wrap_id,
        )
        .unwrap();
        assert_eq!(
            u64::from_be_bytes(record2.nonce[4..12].try_into().unwrap()),
            1
        );

        let recovered1 = load_and_unwrap_dek(
            &dir,
            "file1.qvdk",
            &wrapping_key,
            &vault_id,
            &sample_file_id(0x11),
            &wrap_id,
        )
        .unwrap();
        let recovered2 = load_and_unwrap_dek(
            &dir,
            "file2.qvdk",
            &wrapping_key,
            &vault_id,
            &sample_file_id(0x22),
            &wrap_id,
        )
        .unwrap();

        assert_eq!(recovered1.expose(), dek1_bytes.as_slice());
        assert_eq!(recovered2.expose(), dek2.expose());
        assert_ne!(recovered1.expose(), recovered2.expose());

        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn saved_wrapped_dek_has_0600_permissions_and_contains_no_plaintext_dek() {
        use std::os::unix::fs::PermissionsExt;

        let dir = test_temp_dir("qv-dek-perms");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x33);
        let wrapping_key = sample_wrapping_key(0x33);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let (dek, _) = generate_and_save_file_dek(
            &dir,
            "secret.qvdk",
            &wrapping_key,
            &allocator,
            vault_id,
            file_id,
            wrap_id,
        )
        .unwrap();

        let path = dir.join("secret.qvdk");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let raw_disk_bytes = fs::read(&path).unwrap();
        assert!(
            !raw_disk_bytes.windows(DEK_LEN).any(|w| w == dek.expose()),
            "plaintext DEK must never appear on disk"
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_plaintext_dek_appears_in_serialized_record() {
        let dir = test_temp_dir("qv-dek-no-pt");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x44);
        let wrapping_key = sample_wrapping_key(0x44);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let (dek, record) = generate_and_save_file_dek(
            &dir,
            "file.qvdk",
            &wrapping_key,
            &allocator,
            vault_id,
            file_id,
            wrap_id,
        )
        .unwrap();

        let disk_bytes = fs::read(dir.join("file.qvdk")).unwrap();
        assert_eq!(disk_bytes, record.to_bytes());
        assert!(!disk_bytes.windows(DEK_LEN).any(|w| w == dek.expose()));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unwrap_fails_with_wrong_wrapping_key() {
        let dir = test_temp_dir("qv-dek-wrong-key");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x01);
        let right_key = sample_wrapping_key(0x10);
        let wrap_id = right_key.key_id();
        let wrong_key = sample_wrapping_key(0x20);

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let dek = DataEncryptionKey::generate().unwrap();
        let record = wrap_dek(&right_key, &allocator, vault_id, file_id, wrap_id, &dek).unwrap();

        // Wrong wrapping key with original key_id fails key-binding check.
        let err = unwrap_dek(&wrong_key, &vault_id, &file_id, &wrap_id, &record).unwrap_err();
        assert!(matches!(err, DekError::WrappingKeyIdMismatch));

        // Even if record's wrapping_key_id is rewritten to match wrong_key, AES-GCM tag fails.
        let mut forged_id_record = record;
        forged_id_record.wrapping_key_id = wrong_key.key_id();
        let auth_err = unwrap_dek(
            &wrong_key,
            &vault_id,
            &file_id,
            &wrong_key.key_id(),
            &forged_id_record,
        )
        .unwrap_err();
        assert!(matches!(auth_err, DekError::Authentication));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unwrap_fails_with_wrong_vault_id_or_file_id() {
        let dir = test_temp_dir("qv-dek-wrong-ids");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x01);
        let wrapping_key = sample_wrapping_key(0x10);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let dek = DataEncryptionKey::generate().unwrap();
        let record = wrap_dek(&wrapping_key, &allocator, vault_id, file_id, wrap_id, &dek).unwrap();

        let wrong_vault = [0x99; 16];
        let wrong_file = sample_file_id(0x99);
        let wrong_wrap = [0x99; 16];

        assert!(matches!(
            unwrap_dek(&wrapping_key, &wrong_vault, &file_id, &wrap_id, &record),
            Err(DekError::VaultIdMismatch)
        ));
        assert!(matches!(
            unwrap_dek(&wrapping_key, &vault_id, &wrong_file, &wrap_id, &record),
            Err(DekError::FileIdMismatch)
        ));
        assert!(matches!(
            unwrap_dek(&wrapping_key, &vault_id, &file_id, &wrong_wrap, &record),
            Err(DekError::WrappingKeyIdMismatch)
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unwrap_fails_when_ciphertext_or_nonce_is_modified() {
        let dir = test_temp_dir("qv-dek-tamper");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x02);
        let wrapping_key = sample_wrapping_key(0x12);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let dek = DataEncryptionKey::generate().unwrap();
        let record = wrap_dek(&wrapping_key, &allocator, vault_id, file_id, wrap_id, &dek).unwrap();

        let mut tampered_ct = record.clone();
        tampered_ct.ciphertext[0] ^= 0xFF;
        assert!(matches!(
            unwrap_dek(&wrapping_key, &vault_id, &file_id, &wrap_id, &tampered_ct),
            Err(DekError::Authentication)
        ));

        let mut tampered_nonce = record;
        tampered_nonce.nonce[11] ^= 0x01;
        assert!(matches!(
            unwrap_dek(
                &wrapping_key,
                &vault_id,
                &file_id,
                &wrap_id,
                &tampered_nonce
            ),
            Err(DekError::Authentication)
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn from_bytes_rejects_invalid_magic_version_purpose_algorithm_and_zero_ids() {
        let dir = test_temp_dir("qv-dek-parse");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x05);
        let wrapping_key = sample_wrapping_key(0x05);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();
        let dek = DataEncryptionKey::generate().unwrap();
        let record = wrap_dek(&wrapping_key, &allocator, vault_id, file_id, wrap_id, &dek).unwrap();
        let valid = record.to_bytes();

        // Invalid magic
        let mut bad_magic = valid.clone();
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(matches!(
            WrappedDekRecord::from_bytes(&bad_magic),
            Err(DekError::InvalidMagic)
        ));

        // Unsupported version
        let mut bad_ver = valid.clone();
        bad_ver[4..6].copy_from_slice(&99_u16.to_be_bytes());
        assert!(matches!(
            WrappedDekRecord::from_bytes(&bad_ver),
            Err(DekError::UnsupportedVersion)
        ));

        // Zero vault ID
        let mut zero_vault = valid.clone();
        zero_vault[6..22].fill(0);
        assert!(matches!(
            WrappedDekRecord::from_bytes(&zero_vault),
            Err(DekError::InvalidIdentifier)
        ));

        // Unsupported purpose
        let mut bad_purpose = valid.clone();
        bad_purpose[54] = 9;
        assert!(matches!(
            WrappedDekRecord::from_bytes(&bad_purpose),
            Err(DekError::UnsupportedPurpose)
        ));

        // Unsupported algorithm
        let mut bad_alg = valid;
        bad_alg[55] = 9;
        assert!(matches!(
            WrappedDekRecord::from_bytes(&bad_alg),
            Err(DekError::UnsupportedAlgorithm)
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn from_bytes_rejects_truncated_and_oversized_records() {
        let dir = test_temp_dir("qv-dek-bounds");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x06);
        let wrapping_key = sample_wrapping_key(0x06);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();
        let dek = DataEncryptionKey::generate().unwrap();
        let valid = wrap_dek(&wrapping_key, &allocator, vault_id, file_id, wrap_id, &dek)
            .unwrap()
            .to_bytes();

        // Truncated header
        assert!(matches!(
            WrappedDekRecord::from_bytes(&valid[..WRAPPED_DEK_HEADER_SIZE - 1]),
            Err(DekError::TruncatedHeader)
        ));

        // Truncated ciphertext
        assert!(matches!(
            WrappedDekRecord::from_bytes(&valid[..valid.len() - 1]),
            Err(DekError::TruncatedCiphertext)
        ));

        // Trailing bytes (inconsistent length)
        let mut extra = valid.clone();
        extra.push(0xAA);
        assert!(matches!(
            WrappedDekRecord::from_bytes(&extra),
            Err(DekError::InvalidCiphertextLength)
        ));

        // Oversized record
        let oversized = vec![0_u8; MAX_WRAPPED_DEK_RECORD_SIZE + 1];
        assert!(matches!(
            WrappedDekRecord::from_bytes(&oversized),
            Err(DekError::OversizedRecord)
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_missing_record_fails_closed() {
        let dir = test_temp_dir("qv-dek-missing");
        let err = load_wrapped_dek_record(&dir, "nonexistent.qvdk").unwrap_err();
        assert!(matches!(err, DekError::MissingRecord));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn duplicate_file_record_initialization_refuses_silent_regeneration() {
        let dir = test_temp_dir("qv-dek-dup");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x07);
        let wrapping_key = sample_wrapping_key(0x07);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let (original_dek, _) = generate_and_save_file_dek(
            &dir,
            "existing.qvdk",
            &wrapping_key,
            &allocator,
            vault_id,
            file_id,
            wrap_id,
        )
        .unwrap();

        let counter_before = allocator.next_counter().unwrap();

        // Second initialization for the same record must fail closed without touching disk or nonce counter.
        let err = generate_and_save_file_dek(
            &dir,
            "existing.qvdk",
            &wrapping_key,
            &allocator,
            vault_id,
            file_id,
            wrap_id,
        )
        .unwrap_err();
        assert!(matches!(err, DekError::RecordAlreadyExists));
        assert_eq!(allocator.next_counter().unwrap(), counter_before);

        let recovered = load_and_unwrap_dek(
            &dir,
            "existing.qvdk",
            &wrapping_key,
            &vault_id,
            &file_id,
            &wrap_id,
        )
        .unwrap();
        assert_eq!(recovered.expose(), original_dek.expose());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn atomic_persistence_failure_fails_closed_without_writing_record() {
        let dir = test_temp_dir("qv-dek-io-fail");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x08);
        let wrapping_key = sample_wrapping_key(0x08);
        let wrap_id = wrapping_key.key_id();

        let allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let failing_backend = FailingDekPersistence::new(true);
        let err = generate_and_save_file_dek_with_backend(
            &dir,
            "failed.qvdk",
            &wrapping_key,
            &allocator,
            vault_id,
            file_id,
            wrap_id,
            &failing_backend,
        )
        .unwrap_err();
        assert!(matches!(err, DekError::Io(_)));
        assert!(!dir.join("failed.qvdk").exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nonce_allocation_failure_prevents_wrapping_and_persistence() {
        let dir = test_temp_dir("qv-dek-nonce-fail");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x09);
        let wrapping_key = sample_wrapping_key(0x09);
        let wrap_id = wrapping_key.key_id();

        let fail_flag = Arc::new(AtomicBool::new(false));
        let nonce_backend = FailingNoncePersistence {
            fail_write: Arc::clone(&fail_flag),
        };
        let allocator = NonceAllocator::init_with_backend(
            &dir,
            "dek_wrapping.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::DekWrapping,
            [1, 2, 3, 4],
            nonce_backend,
        )
        .unwrap();

        fail_flag.store(true, Ordering::SeqCst);

        let err = generate_and_save_file_dek(
            &dir,
            "never_created.qvdk",
            &wrapping_key,
            &allocator,
            vault_id,
            file_id,
            wrap_id,
        )
        .unwrap_err();
        assert!(matches!(err, DekError::Nonce(NonceError::Io(_))));
        assert!(!dir.join("never_created.qvdk").exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wrap_dek_rejects_wrong_nonce_domain_to_prevent_allocator_bypass() {
        let dir = test_temp_dir("qv-dek-wrong-domain");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x0A);
        let wrapping_key = sample_wrapping_key(0x0A);
        let wrap_id = wrapping_key.key_id();

        // Create an allocator in FileChunk domain instead of DekWrapping.
        let wrong_allocator = NonceAllocator::init_new(
            &dir,
            "chunk.qvnc",
            vault_id,
            wrap_id,
            NonceDomain::FileChunk,
        )
        .unwrap();

        let dek = DataEncryptionKey::generate().unwrap();
        let err = wrap_dek(
            &wrapping_key,
            &wrong_allocator,
            vault_id,
            file_id,
            wrap_id,
            &dek,
        )
        .unwrap_err();
        assert!(matches!(err, DekError::InvalidNonceDomain));
        // Must not have consumed a nonce from the wrong-domain allocator.
        assert_eq!(wrong_allocator.next_counter().unwrap(), 0);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn atomic_replace_wrapped_dek_record_updates_record_cleanly() {
        let dir = test_temp_dir("qv-dek-replace");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x0B);
        let old_key = sample_wrapping_key(0x0B);
        let new_key = sample_wrapping_key(0x0C);
        let old_wrap_id = old_key.key_id();
        let new_wrap_id = new_key.key_id();

        let old_allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping_old.qvnc",
            vault_id,
            old_wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();
        let new_allocator = NonceAllocator::init_new(
            &dir,
            "dek_wrapping_new.qvnc",
            vault_id,
            new_wrap_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let (dek, _) = generate_and_save_file_dek(
            &dir,
            "rotatable.qvdk",
            &old_key,
            &old_allocator,
            vault_id,
            file_id,
            old_wrap_id,
        )
        .unwrap();

        // Re-wrap the same DEK under a rotated wrapping key and atomically replace.
        let rotated_record = wrap_dek(
            &new_key,
            &new_allocator,
            vault_id,
            file_id,
            new_wrap_id,
            &dek,
        )
        .unwrap();
        replace_wrapped_dek_record(&dir, "rotatable.qvdk", &rotated_record).unwrap();

        // Old wrapping key must no longer unwrap the replaced record.
        assert!(matches!(
            load_and_unwrap_dek(
                &dir,
                "rotatable.qvdk",
                &old_key,
                &vault_id,
                &file_id,
                &old_wrap_id
            ),
            Err(DekError::WrappingKeyIdMismatch)
        ));

        // New wrapping key recovers the exact original DEK.
        let recovered = load_and_unwrap_dek(
            &dir,
            "rotatable.qvdk",
            &new_key,
            &vault_id,
            &file_id,
            &new_wrap_id,
        )
        .unwrap();
        assert_eq!(recovered.expose(), dek.expose());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_same_file_creation_allows_only_one_winner_and_never_overwrites() {
        use std::sync::Barrier;
        use std::thread;

        let dir = test_temp_dir("qv-dek-concurrent-create");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x5A);
        let wrapping_key = Arc::new(sample_wrapping_key(0x5A));
        let wrap_id = wrapping_key.key_id();

        let allocator = Arc::new(
            NonceAllocator::init_new(
                &dir,
                "dek_wrapping.qvnc",
                vault_id,
                wrap_id,
                NonceDomain::DekWrapping,
            )
            .unwrap(),
        );

        let thread_count = 8;
        let barrier = Arc::new(Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);

        for _ in 0..thread_count {
            let dir_clone = dir.clone();
            let key_clone = Arc::clone(&wrapping_key);
            let alloc_clone = Arc::clone(&allocator);
            let barrier_clone = Arc::clone(&barrier);

            handles.push(thread::spawn(move || {
                barrier_clone.wait();
                generate_and_save_file_dek(
                    &dir_clone,
                    "race.qvdk",
                    &key_clone,
                    &alloc_clone,
                    vault_id,
                    file_id,
                    wrap_id,
                )
            }));
        }

        let mut winners = Vec::new();
        let mut already_exists_count = 0usize;
        for handle in handles {
            match handle.join().unwrap() {
                Ok((dek, _)) => winners.push(dek.expose().to_vec()),
                Err(DekError::RecordAlreadyExists) => already_exists_count += 1,
                Err(other) => panic!("unexpected error during concurrent create: {other}"),
            }
        }

        assert_eq!(winners.len(), 1, "exactly one creator must win");
        assert_eq!(already_exists_count, thread_count - 1);

        let recovered = load_and_unwrap_dek(
            &dir,
            "race.qvdk",
            &wrapping_key,
            &vault_id,
            &file_id,
            &wrap_id,
        )
        .unwrap();
        assert_eq!(recovered.expose(), winners[0].as_slice());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wrapping_key_reconstructed_after_restart_recovers_dek() {
        let dir = test_temp_dir("qv-dek-reconstruct");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x6B);
        let master_secret = [0x7E; 32];
        let hkdf_salt = [0x3C; 16];

        let (original_dek_bytes, saved_wrap_id) = {
            let wrapping_key = DekWrappingKey::derive(&master_secret, &hkdf_salt).unwrap();
            let wrap_id = wrapping_key.key_id();
            let allocator = NonceAllocator::init_new(
                &dir,
                "dek_wrapping.qvnc",
                vault_id,
                wrap_id,
                NonceDomain::DekWrapping,
            )
            .unwrap();
            let (dek, _) = generate_and_save_file_dek(
                &dir,
                "restart.qvdk",
                &wrapping_key,
                &allocator,
                vault_id,
                file_id,
                wrap_id,
            )
            .unwrap();
            (dek.expose().to_vec(), wrap_id)
        };

        // Reconstruct DekWrappingKey from master secret + salt after simulated restart.
        let reconstructed_key = DekWrappingKey::derive(&master_secret, &hkdf_salt).unwrap();
        assert_eq!(reconstructed_key.key_id(), saved_wrap_id);

        let recovered = load_and_unwrap_dek(
            &dir,
            "restart.qvdk",
            &reconstructed_key,
            &vault_id,
            &file_id,
            &reconstructed_key.key_id(),
        )
        .unwrap();
        assert_eq!(recovered.expose(), original_dek_bytes.as_slice());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wrap_and_unwrap_reject_key_id_not_matching_actual_wrapping_key() {
        let dir = test_temp_dir("qv-dek-keyid-bind");
        let vault_id = sample_vault_id();
        let file_id = sample_file_id(0x7C);
        let wrapping_key = sample_wrapping_key(0x7C);
        let mismatched_id = [0xDE; 16];

        // Allocator initialized with mismatched_id.
        let mismatched_allocator = NonceAllocator::init_new(
            &dir,
            "mismatched.qvnc",
            vault_id,
            mismatched_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let dek = DataEncryptionKey::generate().unwrap();
        let err = wrap_dek(
            &wrapping_key,
            &mismatched_allocator,
            vault_id,
            file_id,
            mismatched_id,
            &dek,
        )
        .unwrap_err();
        assert!(matches!(err, DekError::WrappingKeyIdMismatch));
        assert_eq!(mismatched_allocator.next_counter().unwrap(), 0);

        // Valid wrap followed by unwrap with a mismatched wrapping_key_id.
        let valid_id = wrapping_key.key_id();
        let valid_allocator = NonceAllocator::init_new(
            &dir,
            "valid.qvnc",
            vault_id,
            valid_id,
            NonceDomain::DekWrapping,
        )
        .unwrap();
        let record = wrap_dek(
            &wrapping_key,
            &valid_allocator,
            vault_id,
            file_id,
            valid_id,
            &dek,
        )
        .unwrap();

        let unwrap_err =
            unwrap_dek(&wrapping_key, &vault_id, &file_id, &mismatched_id, &record).unwrap_err();
        assert!(matches!(unwrap_err, DekError::WrappingKeyIdMismatch));

        fs::remove_dir_all(dir).unwrap();
    }
}
