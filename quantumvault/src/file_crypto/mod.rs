//! Streaming chunked AES-256-GCM file encryption and decryption (`.qvlt` format).
//!
//! Files are split into bounded chunks, each encrypted independently with
//! AES-256-GCM using a per-file `DataEncryptionKey` and a unique 96-bit nonce
//! durably reserved from `NonceAllocator` under `NonceDomain::FileChunk`.
//!
//! # Security Boundaries
//!
//! - `EncryptedQuantumVaultFs` uses this engine through `EncryptedBackingStore`;
//!   Linux mount and remount acceptance testing remains pending.
//! - Each chunk is authenticated before any of its plaintext is written to the
//!   destination stream or temporary output file. However, `decrypt_stream`
//!   writes to an arbitrary `Write` sink and cannot roll back plaintext from
//!   earlier authenticated chunks if a *later* chunk fails authentication.
//! - `decrypt_file` writes to a `0600` temporary file and atomically renames it
//!   only after *all* chunks authenticate and the output is synced, ensuring
//!   partial plaintext is never published on failure.

use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroize;

use crate::dek::{DEK_LEN, DataEncryptionKey};
use crate::key_manager::{AES_GCM_NONCE_LEN, MIN_CIPHERTEXT_LEN};
use crate::nonce::{
    AllocatedNonceRange, NonceAllocator, NonceDomain, NonceError, NoncePersistence,
};
use crate::storage;

pub const QVLT_MAGIC: &[u8; 4] = b"QVLT";
pub const QVLT_VERSION: u16 = 1;
pub const QVLT_HEADER_SIZE: usize = 50;
pub const QVLT_CHUNK_HEADER_SIZE: usize = 24;

pub const MIN_CHUNK_SIZE: u32 = 4096; // 4 KiB
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024; // 64 KiB
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024; // 16 MiB

/// Parsed `.qvlt` file header (50 bytes on disk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QvltHeader {
    pub version: u16,
    pub vault_id: [u8; 16],
    pub file_id: [u8; 16],
    pub chunk_size: u32,
    pub chunk_count: u64,
}

impl QvltHeader {
    /// Serializes the 50-byte `.qvlt` header in big-endian byte order.
    pub fn to_bytes(&self) -> [u8; QVLT_HEADER_SIZE] {
        let mut buf = [0_u8; QVLT_HEADER_SIZE];
        buf[0..4].copy_from_slice(QVLT_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_be_bytes());
        buf[6..22].copy_from_slice(&self.vault_id);
        buf[22..38].copy_from_slice(&self.file_id);
        buf[38..42].copy_from_slice(&self.chunk_size.to_be_bytes());
        buf[42..50].copy_from_slice(&self.chunk_count.to_be_bytes());
        buf
    }

    /// Parses and strictly validates a 50-byte `.qvlt` header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FileCryptoError> {
        if bytes.len() < QVLT_HEADER_SIZE {
            return Err(FileCryptoError::TruncatedHeader);
        }
        if &bytes[0..4] != QVLT_MAGIC {
            return Err(FileCryptoError::InvalidMagic);
        }

        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != QVLT_VERSION {
            return Err(FileCryptoError::UnsupportedVersion);
        }

        let mut vault_id = [0_u8; 16];
        vault_id.copy_from_slice(&bytes[6..22]);
        validate_identifier(&vault_id)?;

        let mut file_id = [0_u8; 16];
        file_id.copy_from_slice(&bytes[22..38]);
        validate_identifier(&file_id)?;

        let chunk_size = u32::from_be_bytes([bytes[38], bytes[39], bytes[40], bytes[41]]);
        validate_chunk_size(chunk_size)?;

        let chunk_count = u64::from_be_bytes([
            bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47], bytes[48], bytes[49],
        ]);

        Ok(Self {
            version,
            vault_id,
            file_id,
            chunk_size,
            chunk_count,
        })
    }
}

/// Validates that a 128-bit identifier (vault or file) is non-zero.
fn validate_identifier(id: &[u8; 16]) -> Result<(), FileCryptoError> {
    if id.iter().all(|&b| b == 0) {
        return Err(FileCryptoError::InvalidIdentifier);
    }
    Ok(())
}

/// Validates that `chunk_size` is within `[MIN_CHUNK_SIZE, MAX_CHUNK_SIZE]`.
pub fn validate_chunk_size(chunk_size: u32) -> Result<usize, FileCryptoError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(FileCryptoError::InvalidChunkSize);
    }
    Ok(chunk_size as usize)
}

/// Constructs deterministic Associated Authenticated Data (AAD) for a `.qvlt` chunk.
///
/// Binds format version, vault ID, file ID, chunk size, chunk index,
/// chunk plaintext length, and final-chunk flag.
fn chunk_aad(
    version: u16,
    vault_id: &[u8; 16],
    file_id: &[u8; 16],
    chunk_size: u32,
    chunk_index: u64,
    plaintext_len: u32,
    is_final: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(75);
    aad.extend_from_slice(b"QuantumVault/file-chunk/");
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(file_id);
    aad.extend_from_slice(&chunk_size.to_be_bytes());
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Reads into `buf` until either `buf.len()` bytes are read or EOF is reached.
fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

/// Reads `buf.len()` bytes, distinguishing clean EOF at byte 0 from mid-record truncation.
enum ExactReadStatus {
    Complete,
    EofAtStart,
    Truncated,
}

fn read_exact_status<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<ExactReadStatus> {
    let read = read_exact_or_eof(reader, buf)?;
    if read == 0 {
        Ok(ExactReadStatus::EofAtStart)
    } else if read < buf.len() {
        Ok(ExactReadStatus::Truncated)
    } else {
        Ok(ExactReadStatus::Complete)
    }
}

/// Validates that `nonce_allocator` is bound to `NonceDomain::FileChunk`, `vault_id`, and `dek.key_id()`.
fn validate_chunk_allocator<P: NoncePersistence>(
    nonce_allocator: &NonceAllocator<P>,
    vault_id: &[u8; 16],
    dek: &DataEncryptionKey,
) -> Result<(), FileCryptoError> {
    if nonce_allocator.domain()? != NonceDomain::FileChunk {
        return Err(FileCryptoError::InvalidNonceDomain);
    }
    if &nonce_allocator.vault_id()? != vault_id {
        return Err(FileCryptoError::VaultIdMismatch);
    }
    if nonce_allocator.key_id()? != dek.key_id() {
        return Err(FileCryptoError::KeyIdMismatch);
    }
    Ok(())
}

/// Streams plaintext from `reader`, encrypts it in bounded chunks using `dek` and
/// persistent nonces from `nonce_allocator`, and writes a `.qvlt` stream to `writer`.
///
/// Each chunk's nonce is durably reserved and persisted *before* AES-256-GCM encryption.
/// `writer` is updated with the final `chunk_count` in the header after streaming completes.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_stream<R: Read, W: Write + Seek, P: NoncePersistence>(
    reader: &mut R,
    writer: &mut W,
    dek: &DataEncryptionKey,
    nonce_allocator: &NonceAllocator<P>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    chunk_size: u32,
) -> Result<QvltHeader, FileCryptoError> {
    encrypt_stream_inner(
        reader,
        writer,
        dek,
        nonce_allocator,
        vault_id,
        file_id,
        chunk_size,
        None,
    )
}

/// Encrypts a stream after durably reserving exactly `nonce_count` consecutive
/// nonces in one metadata update. Any unused reserved values are intentionally
/// skipped, preserving crash safety without a durable write for every chunk.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_stream_with_nonce_count<R: Read, W: Write + Seek, P: NoncePersistence>(
    reader: &mut R,
    writer: &mut W,
    dek: &DataEncryptionKey,
    nonce_allocator: &NonceAllocator<P>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    chunk_size: u32,
    nonce_count: u64,
) -> Result<QvltHeader, FileCryptoError> {
    let nonce_range = nonce_allocator.allocate_range(nonce_count)?;
    encrypt_stream_inner(
        reader,
        writer,
        dek,
        nonce_allocator,
        vault_id,
        file_id,
        chunk_size,
        Some(nonce_range),
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_stream_inner<R: Read, W: Write + Seek, P: NoncePersistence>(
    reader: &mut R,
    writer: &mut W,
    dek: &DataEncryptionKey,
    nonce_allocator: &NonceAllocator<P>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    chunk_size: u32,
    nonce_range: Option<AllocatedNonceRange>,
) -> Result<QvltHeader, FileCryptoError> {
    validate_identifier(&vault_id)?;
    validate_identifier(&file_id)?;
    let chunk_size_usize = validate_chunk_size(chunk_size)?;
    if dek.len() != DEK_LEN {
        return Err(FileCryptoError::InvalidKey);
    }
    validate_chunk_allocator(nonce_allocator, &vault_id, dek)?;

    let cipher =
        Aes256Gcm::new_from_slice(dek.expose()).map_err(|_| FileCryptoError::InvalidKey)?;

    let header_pos = writer.stream_position()?;
    let mut header = QvltHeader {
        version: QVLT_VERSION,
        vault_id,
        file_id,
        chunk_size,
        chunk_count: 0,
    };
    writer.write_all(&header.to_bytes())?;

    let mut chunk_buf = vec![0_u8; chunk_size_usize];
    let mut peek: Option<u8> = None;
    let mut chunk_index: u64 = 0;

    let result: Result<(), FileCryptoError> = (|| {
        loop {
            let filled = if let Some(first) = peek.take() {
                chunk_buf[0] = first;
                let rest = read_exact_or_eof(reader, &mut chunk_buf[1..])?;
                1 + rest
            } else {
                read_exact_or_eof(reader, &mut chunk_buf)?
            };

            if filled == 0 && chunk_index > 0 {
                break;
            }

            let is_final = if filled < chunk_size_usize {
                true
            } else {
                let mut next_byte = [0_u8; 1];
                if read_exact_or_eof(reader, &mut next_byte)? == 0 {
                    true
                } else {
                    peek = Some(next_byte[0]);
                    false
                }
            };

            let plaintext_len =
                u32::try_from(filled).map_err(|_| FileCryptoError::IntegerOverflow)?;
            let allocated_nonce = match nonce_range {
                Some(range) => range.nonce_at(chunk_index)?,
                None => nonce_allocator.allocate_nonce()?,
            };
            let aad = chunk_aad(
                QVLT_VERSION,
                &vault_id,
                &file_id,
                chunk_size,
                chunk_index,
                plaintext_len,
                is_final,
            );

            let nonce = Nonce::from_slice(&allocated_nonce.bytes);
            let ciphertext = cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: &chunk_buf[..filled],
                        aad: &aad,
                    },
                )
                .map_err(|_| FileCryptoError::Encryption)?;

            chunk_buf[..filled].zeroize();

            let ct_len =
                u32::try_from(ciphertext.len()).map_err(|_| FileCryptoError::IntegerOverflow)?;

            writer.write_all(&chunk_index.to_be_bytes())?;
            writer.write_all(&allocated_nonce.bytes)?;
            writer.write_all(&ct_len.to_be_bytes())?;
            writer.write_all(&ciphertext)?;

            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(FileCryptoError::IntegerOverflow)?;

            if is_final {
                break;
            }
        }
        Ok(())
    })();

    chunk_buf.zeroize();
    result?;

    header.chunk_count = chunk_index;
    writer.seek(SeekFrom::Start(header_pos))?;
    writer.write_all(&header.to_bytes())?;
    writer.seek(SeekFrom::End(0))?;
    writer.flush()?;

    Ok(header)
}

/// Streams and authenticates a `.qvlt` input stream, writing verified plaintext to `writer`.
///
/// Every chunk is authenticated with AES-256-GCM before any of its plaintext bytes
/// are written to `writer`. Malformed headers, truncated streams, missing/duplicated/
/// reordered chunks, trailing bytes, or authentication failures fail closed.
///
/// # Streaming Semantics
///
/// Because `writer` is an arbitrary `Write` stream, `decrypt_stream` is **not**
/// transactional: if an earlier chunk authenticates and is written to `writer`, and
/// a later chunk fails authentication or the stream is truncated, already-written
/// bytes cannot be rolled back. Use [`decrypt_file`] when atomic all-or-nothing
/// output publication is required.
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &DataEncryptionKey,
    expected_vault_id: &[u8; 16],
    expected_file_id: &[u8; 16],
) -> Result<QvltHeader, FileCryptoError> {
    validate_identifier(expected_vault_id)?;
    validate_identifier(expected_file_id)?;
    if dek.len() != DEK_LEN {
        return Err(FileCryptoError::InvalidKey);
    }

    let mut header_bytes = [0_u8; QVLT_HEADER_SIZE];
    match read_exact_status(reader, &mut header_bytes)? {
        ExactReadStatus::Complete => {}
        ExactReadStatus::EofAtStart | ExactReadStatus::Truncated => {
            return Err(FileCryptoError::TruncatedHeader);
        }
    }

    let header = QvltHeader::from_bytes(&header_bytes)?;
    if &header.vault_id != expected_vault_id {
        return Err(FileCryptoError::VaultIdMismatch);
    }
    if &header.file_id != expected_file_id {
        return Err(FileCryptoError::FileIdMismatch);
    }
    if header.chunk_count == 0 {
        return Err(FileCryptoError::MissingChunk);
    }

    let max_ct_len = header
        .chunk_size
        .checked_add(MIN_CIPHERTEXT_LEN as u32)
        .ok_or(FileCryptoError::IntegerOverflow)?;
    let min_non_empty_ct_len = (MIN_CIPHERTEXT_LEN as u32)
        .checked_add(1)
        .ok_or(FileCryptoError::IntegerOverflow)?;

    let cipher =
        Aes256Gcm::new_from_slice(dek.expose()).map_err(|_| FileCryptoError::InvalidKey)?;

    let mut chunk_header = [0_u8; QVLT_CHUNK_HEADER_SIZE];
    let mut ct_buf = Vec::new();

    for expected_index in 0..header.chunk_count {
        match read_exact_status(reader, &mut chunk_header)? {
            ExactReadStatus::Complete => {}
            ExactReadStatus::EofAtStart => return Err(FileCryptoError::MissingChunk),
            ExactReadStatus::Truncated => return Err(FileCryptoError::TruncatedChunk),
        }

        let chunk_index = u64::from_be_bytes([
            chunk_header[0],
            chunk_header[1],
            chunk_header[2],
            chunk_header[3],
            chunk_header[4],
            chunk_header[5],
            chunk_header[6],
            chunk_header[7],
        ]);

        if chunk_index < expected_index {
            return Err(FileCryptoError::DuplicatedOrReorderedChunk);
        }
        if chunk_index > expected_index {
            return Err(FileCryptoError::MissingOrReorderedChunk);
        }

        let mut nonce_bytes = [0_u8; AES_GCM_NONCE_LEN];
        nonce_bytes.copy_from_slice(&chunk_header[8..20]);

        let ct_len = u32::from_be_bytes([
            chunk_header[20],
            chunk_header[21],
            chunk_header[22],
            chunk_header[23],
        ]);

        let min_ct_len_for_chunk = if header.chunk_count == 1 && expected_index == 0 {
            MIN_CIPHERTEXT_LEN as u32
        } else {
            min_non_empty_ct_len
        };

        if ct_len < min_ct_len_for_chunk || ct_len > max_ct_len {
            return Err(FileCryptoError::InvalidCiphertextLength);
        }

        let plaintext_len = ct_len
            .checked_sub(MIN_CIPHERTEXT_LEN as u32)
            .ok_or(FileCryptoError::InvalidCiphertextLength)?;

        let next_index = expected_index
            .checked_add(1)
            .ok_or(FileCryptoError::IntegerOverflow)?;
        let is_final = next_index == header.chunk_count;

        if !is_final && plaintext_len != header.chunk_size {
            return Err(FileCryptoError::InvalidCiphertextLength);
        }

        ct_buf.resize(ct_len as usize, 0);
        match read_exact_status(reader, &mut ct_buf)? {
            ExactReadStatus::Complete => {}
            ExactReadStatus::EofAtStart | ExactReadStatus::Truncated => {
                return Err(FileCryptoError::TruncatedChunk);
            }
        }

        let aad = chunk_aad(
            header.version,
            &header.vault_id,
            &header.file_id,
            header.chunk_size,
            chunk_index,
            plaintext_len,
            is_final,
        );

        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ct_buf,
                    aad: &aad,
                },
            )
            .map_err(|_| FileCryptoError::Authentication)?;

        let write_res = writer.write_all(&plaintext);
        plaintext.zeroize();
        write_res?;
    }

    let mut trailing = [0_u8; 1];
    if read_exact_or_eof(reader, &mut trailing)? > 0 {
        return Err(FileCryptoError::TrailingData);
    }

    writer.flush()?;
    Ok(header)
}

/// Encrypts `input_path` to `output_dir/output_filename` via a temporary file and atomic rename.
///
/// On any failure (including I/O or nonce allocation failure), the temporary file is
/// removed and no partial `.qvlt` file is published.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_file<P: NoncePersistence>(
    input_path: &Path,
    output_dir: &Path,
    output_filename: &str,
    dek: &DataEncryptionKey,
    nonce_allocator: &NonceAllocator<P>,
    vault_id: [u8; 16],
    file_id: [u8; 16],
    chunk_size: u32,
) -> Result<QvltHeader, FileCryptoError> {
    storage::validate_filename(output_filename).map_err(|_| FileCryptoError::InvalidFilename)?;
    validate_identifier(&vault_id)?;
    validate_identifier(&file_id)?;
    validate_chunk_size(chunk_size)?;
    validate_chunk_allocator(nonce_allocator, &vault_id, dek)?;

    if !output_dir.is_dir() {
        return Err(FileCryptoError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "output directory does not exist",
        )));
    }

    let input_file = File::open(input_path)?;
    let mut reader = BufReader::new(input_file);

    let (temp_path, mut temp_file) = storage::create_temp_file(output_dir)?;

    let encrypt_result = (|| {
        let header = encrypt_stream(
            &mut reader,
            &mut temp_file,
            dek,
            nonce_allocator,
            vault_id,
            file_id,
            chunk_size,
        )?;
        temp_file.sync_all()?;
        drop(temp_file);

        let destination = output_dir.join(output_filename);
        fs::rename(&temp_path, &destination)?;
        File::open(output_dir)?.sync_all()?;
        Ok(header)
    })();

    if encrypt_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    encrypt_result
}

/// Decrypts `input_path` to `output_dir/output_filename` via a temporary file and atomic rename.
///
/// Every chunk is authenticated before its plaintext is written to the temporary file.
/// If any chunk fails authentication, or any parsing/I/O error occurs, the temporary
/// file is deleted and no plaintext output is published.
pub fn decrypt_file(
    input_path: &Path,
    output_dir: &Path,
    output_filename: &str,
    dek: &DataEncryptionKey,
    expected_vault_id: &[u8; 16],
    expected_file_id: &[u8; 16],
) -> Result<QvltHeader, FileCryptoError> {
    storage::validate_filename(output_filename).map_err(|_| FileCryptoError::InvalidFilename)?;
    validate_identifier(expected_vault_id)?;
    validate_identifier(expected_file_id)?;

    if !output_dir.is_dir() {
        return Err(FileCryptoError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "output directory does not exist",
        )));
    }

    let input_file = File::open(input_path)?;
    let mut reader = BufReader::new(input_file);

    let (temp_path, mut temp_file) = storage::create_temp_file(output_dir)?;

    let decrypt_result = (|| {
        let header = decrypt_stream(
            &mut reader,
            &mut temp_file,
            dek,
            expected_vault_id,
            expected_file_id,
        )?;
        temp_file.sync_all()?;
        drop(temp_file);

        let destination = output_dir.join(output_filename);
        fs::rename(&temp_path, &destination)?;
        File::open(output_dir)?.sync_all()?;
        Ok(header)
    })();

    if decrypt_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    decrypt_result
}

/// Errors returned by chunked `.qvlt` encryption, decryption, and validation.
#[derive(Debug)]
pub enum FileCryptoError {
    InvalidFilename,
    InvalidIdentifier,
    InvalidChunkSize,
    InvalidKey,
    InvalidNonceDomain,
    VaultIdMismatch,
    FileIdMismatch,
    KeyIdMismatch,
    InvalidMagic,
    UnsupportedVersion,
    TruncatedHeader,
    TruncatedChunk,
    MissingChunk,
    MissingOrReorderedChunk,
    DuplicatedOrReorderedChunk,
    TrailingData,
    InvalidCiphertextLength,
    IntegerOverflow,
    Encryption,
    Authentication,
    Nonce(NonceError),
    Io(io::Error),
}

impl From<NonceError> for FileCryptoError {
    fn from(error: NonceError) -> Self {
        Self::Nonce(error)
    }
}

impl From<io::Error> for FileCryptoError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for FileCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFilename => write!(f, "invalid output filename"),
            Self::InvalidIdentifier => write!(f, "invalid zero identifier in .qvlt metadata"),
            Self::InvalidChunkSize => write!(
                f,
                "chunk size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE} bytes"
            ),
            Self::InvalidKey => write!(f, "invalid DEK length (expected 32 bytes)"),
            Self::InvalidNonceDomain => {
                write!(f, "nonce allocator domain must be NonceDomain::FileChunk")
            }
            Self::VaultIdMismatch => write!(f, "vault ID mismatch in .qvlt header"),
            Self::FileIdMismatch => write!(f, "file ID mismatch in .qvlt header"),
            Self::KeyIdMismatch => write!(
                f,
                "nonce allocator key ID does not match the DataEncryptionKey"
            ),
            Self::InvalidMagic => write!(f, "invalid .qvlt magic bytes"),
            Self::UnsupportedVersion => write!(f, "unsupported .qvlt format version"),
            Self::TruncatedHeader => write!(f, "truncated .qvlt file header"),
            Self::TruncatedChunk => write!(f, "truncated .qvlt chunk record"),
            Self::MissingChunk => write!(f, "missing expected chunk in .qvlt stream"),
            Self::MissingOrReorderedChunk => write!(f, "missing or reordered chunk index"),
            Self::DuplicatedOrReorderedChunk => write!(f, "duplicated or reordered chunk index"),
            Self::TrailingData => write!(f, "unexpected trailing data after final .qvlt chunk"),
            Self::InvalidCiphertextLength => write!(f, "invalid .qvlt chunk ciphertext length"),
            Self::IntegerOverflow => write!(f, "integer overflow while processing .qvlt stream"),
            Self::Encryption => write!(f, "AES-256-GCM chunk encryption failed"),
            Self::Authentication => write!(
                f,
                "AES-256-GCM chunk authentication failed (wrong DEK, tampered chunk, or modified AAD)"
            ),
            Self::Nonce(err) => write!(f, "nonce allocation failed: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl Error for FileCryptoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Nonce(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dek::{DekError, DekWrappingKey, generate_and_save_file_dek, load_and_unwrap_dek};
    use crate::nonce::{AtomicFilePersistence, FileLockGuard};
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "quantumvault-file-crypto-test-{}-{}",
            std::process::id(),
            id
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn vault_id() -> [u8; 16] {
        [0x11; 16]
    }

    fn file_id() -> [u8; 16] {
        [0x22; 16]
    }

    fn make_chunk_allocator(
        dir: &Path,
        filename: &str,
        dek: &DataEncryptionKey,
    ) -> NonceAllocator<AtomicFilePersistence> {
        NonceAllocator::init_new(
            dir,
            filename,
            vault_id(),
            dek.key_id(),
            NonceDomain::FileChunk,
        )
        .unwrap()
    }

    fn deterministic_data(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xFF) as u8)
            .collect()
    }

    fn count_temp_files(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".quantumvault-") && n.ends_with(".tmp"))
            })
            .count()
    }

    struct FailOnWritePersistence {
        inner: AtomicFilePersistence,
        fail_writes: AtomicBool,
    }

    impl NoncePersistence for FailOnWritePersistence {
        fn acquire_lock(&self, directory: &Path, filename: &str) -> io::Result<FileLockGuard> {
            self.inner.acquire_lock(directory, filename)
        }

        fn write_atomic(
            &self,
            directory: &Path,
            filename: &str,
            contents: &[u8],
        ) -> io::Result<()> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected nonce persistence failure"));
            }
            self.inner.write_atomic(directory, filename, contents)
        }

        fn read_file(&self, directory: &Path, filename: &str) -> io::Result<Vec<u8>> {
            self.inner.read_file(directory, filename)
        }

        fn exists(&self, directory: &Path, filename: &str) -> bool {
            self.inner.exists(directory, filename)
        }
    }

    struct FailingReader {
        data: Vec<u8>,
        pos: usize,
        fail_after: usize,
    }

    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.fail_after {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected mid-stream read failure",
                ));
            }
            let remaining = (self.fail_after - self.pos).min(self.data.len() - self.pos);
            let to_copy = remaining.min(buf.len());
            if to_copy == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected mid-stream read failure",
                ));
            }
            buf[..to_copy].copy_from_slice(&self.data[self.pos..self.pos + to_copy]);
            self.pos += to_copy;
            Ok(to_copy)
        }
    }

    struct FailingWriter {
        written: usize,
        fail_after: usize,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.written >= self.fail_after {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected mid-stream write failure",
                ));
            }
            let allowed = (self.fail_after - self.written).min(buf.len());
            self.written += allowed;
            if allowed < buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected mid-stream write failure",
                ));
            }
            Ok(allowed)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn normal_encryption_and_decryption_round_trip() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = b"QuantumVault Day 15 chunked AES-256-GCM test payload!";

        let mut encrypted = Cursor::new(Vec::new());
        let header = encrypt_stream(
            &mut Cursor::new(plaintext.as_slice()),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            DEFAULT_CHUNK_SIZE,
        )
        .unwrap();

        assert_eq!(header.chunk_count, 1);
        assert_eq!(alloc.next_counter().unwrap(), 1);

        encrypted.set_position(0);
        let mut decrypted = Vec::new();
        let dec_header = decrypt_stream(
            &mut encrypted,
            &mut decrypted,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();

        assert_eq!(dec_header, header);
        assert_eq!(decrypted, plaintext);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_file_round_trip() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);

        let mut encrypted = Cursor::new(Vec::new());
        let header = encrypt_stream(
            &mut Cursor::new(&[]),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        assert_eq!(header.chunk_count, 1);
        assert_eq!(
            encrypted.get_ref().len(),
            QVLT_HEADER_SIZE + QVLT_CHUNK_HEADER_SIZE + MIN_CIPHERTEXT_LEN
        );
        assert_eq!(alloc.next_counter().unwrap(), 1);

        encrypted.set_position(0);
        let mut decrypted = Vec::new();
        decrypt_stream(
            &mut encrypted,
            &mut decrypted,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert!(decrypted.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn small_file_round_trip() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = vec![0xA5_u8; 17];

        let mut encrypted = Cursor::new(Vec::new());
        let header = encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        assert_eq!(header.chunk_count, 1);

        encrypted.set_position(0);
        let mut decrypted = Vec::new();
        decrypt_stream(
            &mut encrypted,
            &mut decrypted,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exact_chunk_size_file_round_trip() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data(MIN_CHUNK_SIZE as usize);

        let mut encrypted = Cursor::new(Vec::new());
        let header = encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        assert_eq!(header.chunk_count, 1);
        assert_eq!(alloc.next_counter().unwrap(), 1);

        encrypted.set_position(0);
        let mut decrypted = Vec::new();
        decrypt_stream(
            &mut encrypted,
            &mut decrypted,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn multiple_exact_chunks_round_trip() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data((MIN_CHUNK_SIZE as usize) * 4);

        let mut encrypted = Cursor::new(Vec::new());
        let header = encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        assert_eq!(header.chunk_count, 4);
        assert_eq!(alloc.next_counter().unwrap(), 4);

        encrypted.set_position(0);
        let mut decrypted = Vec::new();
        decrypt_stream(
            &mut encrypted,
            &mut decrypted,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn partial_final_chunk_round_trip() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data((MIN_CHUNK_SIZE as usize) * 3 + 123);

        let mut encrypted = Cursor::new(Vec::new());
        let header = encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        assert_eq!(header.chunk_count, 4);

        encrypted.set_position(0);
        let mut decrypted = Vec::new();
        decrypt_stream(
            &mut encrypted,
            &mut decrypted,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrong_dek_fails_closed_and_publishes_no_output() {
        let dir = temp_dir();
        let dek1 = DataEncryptionKey::generate().unwrap();
        let dek2 = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek1);

        let src_path = dir.join("plain.bin");
        fs::write(&src_path, deterministic_data(9000)).unwrap();

        encrypt_file(
            &src_path,
            &dir,
            "data.qvlt",
            &dek1,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let err = decrypt_file(
            &dir.join("data.qvlt"),
            &dir,
            "out.bin",
            &dek2,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();

        assert!(matches!(err, FileCryptoError::Authentication));
        assert!(!dir.join("out.bin").exists());
        assert_eq!(count_temp_files(&dir), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn modified_ciphertext_fails_authentication() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data(5000);

        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let mut bytes = encrypted.into_inner();
        // Flip a byte in the first chunk's ciphertext body (after 50B header + 24B chunk header)
        bytes[QVLT_HEADER_SIZE + QVLT_CHUNK_HEADER_SIZE + 5] ^= 0x01;

        let mut decrypted = Vec::new();
        let err = decrypt_stream(
            &mut Cursor::new(&bytes),
            &mut decrypted,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();

        assert!(matches!(err, FileCryptoError::Authentication));
        assert!(decrypted.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn modified_authentication_tag_fails_authentication_without_publishing() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data(9000); // 3 chunks with MIN_CHUNK_SIZE=4096

        let src_path = dir.join("plain.bin");
        fs::write(&src_path, &plaintext).unwrap();
        encrypt_file(
            &src_path,
            &dir,
            "data.qvlt",
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let mut bytes = fs::read(dir.join("data.qvlt")).unwrap();
        // Tamper the final byte of the file (inside final chunk's 16-byte GCM tag)
        let last = bytes.len() - 1;
        bytes[last] ^= 0x80;
        fs::write(dir.join("tampered.qvlt"), &bytes).unwrap();

        let err = decrypt_file(
            &dir.join("tampered.qvlt"),
            &dir,
            "published.bin",
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();

        assert!(matches!(err, FileCryptoError::Authentication));
        assert!(!dir.join("published.bin").exists());
        assert_eq!(count_temp_files(&dir), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn modified_aad_fields_fail_authentication() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data(5000);

        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let raw = encrypted.into_inner();

        // Wrong expected vault_id
        let mut wrong_vault = vault_id();
        wrong_vault[0] ^= 0xFF;
        let err = decrypt_stream(
            &mut Cursor::new(&raw),
            &mut Vec::new(),
            &dek,
            &wrong_vault,
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::VaultIdMismatch));

        // Wrong expected file_id
        let mut wrong_file = file_id();
        wrong_file[0] ^= 0xFF;
        let err = decrypt_stream(
            &mut Cursor::new(&raw),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &wrong_file,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::FileIdMismatch));

        // Tamper chunk_size in header (from 4096 to 4097) -> AAD mismatch
        let mut bad_chunk_size = raw.clone();
        bad_chunk_size[38..42].copy_from_slice(&(MIN_CHUNK_SIZE + 1).to_be_bytes());
        let err = decrypt_stream(
            &mut Cursor::new(&bad_chunk_size),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            FileCryptoError::InvalidCiphertextLength | FileCryptoError::Authentication
        ));

        // Tamper chunk_count in header from 2 to 1 and truncate second chunk -> is_final AAD mismatch!
        let mut truncated_with_edited_count = raw.clone();
        truncated_with_edited_count[42..50].copy_from_slice(&1_u64.to_be_bytes());
        let chunk0_end = QVLT_HEADER_SIZE
            + QVLT_CHUNK_HEADER_SIZE
            + (MIN_CHUNK_SIZE as usize)
            + MIN_CIPHERTEXT_LEN;
        truncated_with_edited_count.truncate(chunk0_end);
        let err = decrypt_stream(
            &mut Cursor::new(&truncated_with_edited_count),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reordered_chunks_are_rejected() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data((MIN_CHUNK_SIZE as usize) * 2);

        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let bytes = encrypted.into_inner();
        let chunk_rec_len = QVLT_CHUNK_HEADER_SIZE + (MIN_CHUNK_SIZE as usize) + MIN_CIPHERTEXT_LEN;
        let header = &bytes[..QVLT_HEADER_SIZE];
        let chunk0 = &bytes[QVLT_HEADER_SIZE..QVLT_HEADER_SIZE + chunk_rec_len];
        let chunk1 = &bytes[QVLT_HEADER_SIZE + chunk_rec_len..];

        let mut reordered = Vec::new();
        reordered.extend_from_slice(header);
        reordered.extend_from_slice(chunk1);
        reordered.extend_from_slice(chunk0);

        let err = decrypt_stream(
            &mut Cursor::new(&reordered),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();

        assert!(matches!(err, FileCryptoError::MissingOrReorderedChunk));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_and_duplicated_chunks_are_rejected() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data((MIN_CHUNK_SIZE as usize) * 2 + 100);

        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let bytes = encrypted.into_inner();
        let chunk_rec_len = QVLT_CHUNK_HEADER_SIZE + (MIN_CHUNK_SIZE as usize) + MIN_CIPHERTEXT_LEN;

        // 1. Missing final chunk (header says 3 chunks, only 2 present)
        let missing_end = QVLT_HEADER_SIZE + chunk_rec_len * 2;
        let err = decrypt_stream(
            &mut Cursor::new(&bytes[..missing_end]),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::MissingChunk));

        // 2. Duplicated chunk 0 replacing chunk 1
        let mut dup = Vec::new();
        dup.extend_from_slice(&bytes[..QVLT_HEADER_SIZE + chunk_rec_len]);
        dup.extend_from_slice(&bytes[QVLT_HEADER_SIZE..QVLT_HEADER_SIZE + chunk_rec_len]);
        dup.extend_from_slice(&bytes[QVLT_HEADER_SIZE + chunk_rec_len * 2..]);
        let err = decrypt_stream(
            &mut Cursor::new(&dup),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::DuplicatedOrReorderedChunk));

        // 3. Extra trailing chunk / trailing bytes after valid stream
        let mut extra = bytes.clone();
        extra.extend_from_slice(&bytes[QVLT_HEADER_SIZE..QVLT_HEADER_SIZE + chunk_rec_len]);
        let err = decrypt_stream(
            &mut Cursor::new(&extra),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::TrailingData));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn truncated_files_are_rejected() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let plaintext = deterministic_data(5000);

        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let bytes = encrypted.into_inner();

        // Truncated header
        let err = decrypt_stream(
            &mut Cursor::new(&bytes[..10]),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::TruncatedHeader));

        // Truncated chunk header
        let err = decrypt_stream(
            &mut Cursor::new(&bytes[..QVLT_HEADER_SIZE + 12]),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::TruncatedChunk));

        // Truncated ciphertext
        let err = decrypt_stream(
            &mut Cursor::new(&bytes[..bytes.len() - 5]),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::TruncatedChunk));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unsupported_versions_and_magic_are_rejected() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);

        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(b"hello"),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let mut bad_ver = encrypted.get_ref().clone();
        bad_ver[4..6].copy_from_slice(&2_u16.to_be_bytes());
        let err = decrypt_stream(
            &mut Cursor::new(&bad_ver),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::UnsupportedVersion));

        let mut bad_magic = encrypted.into_inner();
        bad_magic[0..4].copy_from_slice(b"NOPE");
        let err = decrypt_stream(
            &mut Cursor::new(&bad_magic),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::InvalidMagic));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invalid_lengths_and_bounds_are_rejected() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);

        // Chunk size below MIN_CHUNK_SIZE
        let err = encrypt_stream(
            &mut Cursor::new(b"abc"),
            &mut Cursor::new(Vec::new()),
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE - 1,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::InvalidChunkSize));

        // Chunk size above MAX_CHUNK_SIZE
        let err = encrypt_stream(
            &mut Cursor::new(b"abc"),
            &mut Cursor::new(Vec::new()),
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MAX_CHUNK_SIZE + 1,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::InvalidChunkSize));

        // Zero vault_id / file_id
        let err = encrypt_stream(
            &mut Cursor::new(b"abc"),
            &mut Cursor::new(Vec::new()),
            &dek,
            &alloc,
            [0; 16],
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::InvalidIdentifier));

        // Oversized ciphertext_len in chunk header
        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(b"abc"),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let mut bad_ct_len = encrypted.get_ref().clone();
        let too_big = MIN_CHUNK_SIZE + (MIN_CIPHERTEXT_LEN as u32) + 1;
        bad_ct_len[QVLT_HEADER_SIZE + 20..QVLT_HEADER_SIZE + 24]
            .copy_from_slice(&too_big.to_be_bytes());
        let err = decrypt_stream(
            &mut Cursor::new(&bad_ct_len),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::InvalidCiphertextLength));

        // Below-tag ciphertext length (ct_len = 15)
        let mut short_ct_len = encrypted.into_inner();
        short_ct_len[QVLT_HEADER_SIZE + 20..QVLT_HEADER_SIZE + 24]
            .copy_from_slice(&((MIN_CIPHERTEXT_LEN as u32) - 1).to_be_bytes());
        let err = decrypt_stream(
            &mut Cursor::new(&short_ct_len),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::InvalidCiphertextLength));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nonce_allocation_failure_fails_closed() {
        let dir = temp_dir();
        let backend = FailOnWritePersistence {
            inner: AtomicFilePersistence,
            fail_writes: AtomicBool::new(false),
        };
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = NonceAllocator::init_with_backend(
            &dir,
            "chunk.qvnc",
            vault_id(),
            dek.key_id(),
            NonceDomain::FileChunk,
            [1, 2, 3, 4],
            backend,
        )
        .unwrap();

        // Inject persistence failure before encrypting
        let src_path = dir.join("plain.bin");
        fs::write(&src_path, b"secret payload").unwrap();

        // Re-open with failing backend
        let fail_backend = FailOnWritePersistence {
            inner: AtomicFilePersistence,
            fail_writes: AtomicBool::new(true),
        };
        let failing_alloc = NonceAllocator::open_with_backend(
            &dir,
            "chunk.qvnc",
            &vault_id(),
            &dek.key_id(),
            NonceDomain::FileChunk,
            fail_backend,
        )
        .unwrap();

        let err = encrypt_file(
            &src_path,
            &dir,
            "data.qvlt",
            &dek,
            &failing_alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap_err();

        assert!(matches!(err, FileCryptoError::Nonce(_)));
        assert!(!dir.join("data.qvlt").exists());
        assert_eq!(count_temp_files(&dir), 0);
        assert_eq!(alloc.next_counter().unwrap(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn interrupted_encryption_and_decryption_clean_up_and_never_publish() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);

        // Interrupted encryption mid-stream
        let mut failing_reader = FailingReader {
            data: deterministic_data(10_000),
            pos: 0,
            fail_after: 5_000,
        };
        let mut out_buf = Cursor::new(Vec::new());
        let err = encrypt_stream(
            &mut failing_reader,
            &mut out_buf,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Io(_)));

        // Valid encrypted file, then interrupted decryption writer
        let src_path = dir.join("plain.bin");
        fs::write(&src_path, deterministic_data(10_000)).unwrap();
        encrypt_file(
            &src_path,
            &dir,
            "data.qvlt",
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        let mut enc_file = File::open(dir.join("data.qvlt")).unwrap();
        let mut failing_writer = FailingWriter {
            written: 0,
            fail_after: 5_000,
        };
        let err = decrypt_stream(
            &mut enc_file,
            &mut failing_writer,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Io(_)));
        assert_eq!(count_temp_files(&dir), 0);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn large_file_streaming_round_trip() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);

        // 4 MiB + 333 bytes streamed in 4096-byte chunks (1025 chunks)
        let total_len = 4 * 1024 * 1024 + 333;
        let plaintext = deterministic_data(total_len);
        let src_path = dir.join("large.bin");
        fs::write(&src_path, &plaintext).unwrap();

        let enc_header = encrypt_file(
            &src_path,
            &dir,
            "large.qvlt",
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();
        assert_eq!(enc_header.chunk_count, 1025);
        assert_eq!(alloc.next_counter().unwrap(), 1025);

        let dec_header = decrypt_file(
            &dir.join("large.qvlt"),
            &dir,
            "large_dec.bin",
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert_eq!(dec_header, enc_header);

        let recovered = fs::read(dir.join("large_dec.bin")).unwrap();
        assert_eq!(recovered, plaintext);
        assert_eq!(count_temp_files(&dir), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn integrates_with_day14_dek_wrapping_and_never_regenerates_missing_dek() {
        let dir = temp_dir();
        let wrapping_key = DekWrappingKey::derive(&[0x55; 32], &[0x66; 16]).unwrap();
        let wrap_alloc = NonceAllocator::init_new(
            &dir,
            "dek_wrap.qvnc",
            vault_id(),
            wrapping_key.key_id(),
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let (dek, _) = generate_and_save_file_dek(
            &dir,
            "file.qvdk",
            &wrapping_key,
            &wrap_alloc,
            vault_id(),
            file_id(),
            wrapping_key.key_id(),
        )
        .unwrap();

        let chunk_alloc = make_chunk_allocator(&dir, "file_chunk.qvnc", &dek);
        let src_path = dir.join("input.txt");
        let payload = b"Integrated Day 14 DEK + Day 15 chunked encryption!";
        fs::write(&src_path, payload).unwrap();

        encrypt_file(
            &src_path,
            &dir,
            "file.qvlt",
            &dek,
            &chunk_alloc,
            vault_id(),
            file_id(),
            DEFAULT_CHUNK_SIZE,
        )
        .unwrap();

        // Wrong domain allocator must be rejected
        let domain_err = encrypt_file(
            &src_path,
            &dir,
            "should_not_exist.qvlt",
            &dek,
            &wrap_alloc,
            vault_id(),
            file_id(),
            DEFAULT_CHUNK_SIZE,
        )
        .unwrap_err();
        assert!(matches!(domain_err, FileCryptoError::InvalidNonceDomain));
        assert!(!dir.join("should_not_exist.qvlt").exists());

        // Recover DEK from .qvdk and decrypt
        let recovered_dek = load_and_unwrap_dek(
            &dir,
            "file.qvdk",
            &wrapping_key,
            &vault_id(),
            &file_id(),
            &wrapping_key.key_id(),
        )
        .unwrap();

        decrypt_file(
            &dir.join("file.qvlt"),
            &dir,
            "output.txt",
            &recovered_dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert_eq!(fs::read(dir.join("output.txt")).unwrap(), payload);

        // Missing DEK record must fail closed and never regenerate
        fs::remove_file(dir.join("file.qvdk")).unwrap();
        let missing = load_and_unwrap_dek(
            &dir,
            "file.qvdk",
            &wrapping_key,
            &vault_id(),
            &file_id(),
            &wrapping_key.key_id(),
        )
        .unwrap_err();
        assert!(matches!(missing, DekError::MissingRecord));
        assert!(!dir.join("file.qvdk").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_file_authenticates_metadata_and_rejects_tampering() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let wrong_dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);

        let mut encrypted = Cursor::new(Vec::new());
        encrypt_stream(
            &mut Cursor::new(&[]),
            &mut encrypted,
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();
        let raw = encrypted.into_inner();

        // Wrong DEK must fail authentication on empty files
        let err = decrypt_stream(
            &mut Cursor::new(&raw),
            &mut Vec::new(),
            &wrong_dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));

        // Modified vault_id in header
        let mut bad_vault = raw.clone();
        bad_vault[6] ^= 0x01;
        let mut expected_vault = vault_id();
        expected_vault[0] ^= 0x01;
        let err = decrypt_stream(
            &mut Cursor::new(&bad_vault),
            &mut Vec::new(),
            &dek,
            &expected_vault,
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));

        // Modified file_id in header
        let mut bad_file = raw.clone();
        bad_file[22] ^= 0x01;
        let mut expected_file = file_id();
        expected_file[0] ^= 0x01;
        let err = decrypt_stream(
            &mut Cursor::new(&bad_file),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &expected_file,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));

        // Modified chunk_size in header
        let mut bad_chunk_size = raw.clone();
        bad_chunk_size[38..42].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_be_bytes());
        let err = decrypt_stream(
            &mut Cursor::new(&bad_chunk_size),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));

        // Modified version in header
        let mut bad_version = raw.clone();
        bad_version[4..6].copy_from_slice(&2_u16.to_be_bytes());
        let err = decrypt_stream(
            &mut Cursor::new(&bad_version),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::UnsupportedVersion));

        // Modified tag in empty-file chunk
        let mut bad_tag = raw.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        let err = decrypt_stream(
            &mut Cursor::new(&bad_tag),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));

        // chunk_count = 0 header must be rejected
        let mut zero_chunks = raw[..QVLT_HEADER_SIZE].to_vec();
        zero_chunks[42..50].copy_from_slice(&0_u64.to_be_bytes());
        let err = decrypt_stream(
            &mut Cursor::new(&zero_chunks),
            &mut Vec::new(),
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::MissingChunk));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nonce_key_id_must_match_dek_and_persists_across_recovery() {
        let dir = temp_dir();
        let wrapping_key = DekWrappingKey::derive(&[0x33; 32], &[0x44; 16]).unwrap();
        let wrap_alloc = NonceAllocator::init_new(
            &dir,
            "wrap.qvnc",
            vault_id(),
            wrapping_key.key_id(),
            NonceDomain::DekWrapping,
        )
        .unwrap();

        let (dek, _) = generate_and_save_file_dek(
            &dir,
            "file.qvdk",
            &wrapping_key,
            &wrap_alloc,
            vault_id(),
            file_id(),
            wrapping_key.key_id(),
        )
        .unwrap();
        let expected_key_id = dek.key_id();
        assert_ne!(expected_key_id, file_id());

        // Allocator bound to file_id instead of dek.key_id() must be rejected
        let wrong_id_alloc = NonceAllocator::init_new(
            &dir,
            "wrong_id.qvnc",
            vault_id(),
            file_id(),
            NonceDomain::FileChunk,
        )
        .unwrap();
        let err = encrypt_stream(
            &mut Cursor::new(b"hello"),
            &mut Cursor::new(Vec::new()),
            &dek,
            &wrong_id_alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::KeyIdMismatch));

        // Allocator bound to a different DEK must be rejected
        let other_dek = DataEncryptionKey::generate().unwrap();
        let other_dek_alloc = make_chunk_allocator(&dir, "other_dek.qvnc", &other_dek);
        let err = encrypt_stream(
            &mut Cursor::new(b"hello"),
            &mut Cursor::new(Vec::new()),
            &dek,
            &other_dek_alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::KeyIdMismatch));

        // Initialize valid allocator bound to dek.key_id(), encrypt chunk 0, then simulate restart
        let chunk_alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);
        let src1 = dir.join("p1.bin");
        fs::write(&src1, b"first version").unwrap();
        encrypt_file(
            &src1,
            &dir,
            "f1.qvlt",
            &dek,
            &chunk_alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();
        drop(chunk_alloc);
        drop(dek);

        // Recover DEK and reopen allocator after restart
        let recovered_dek = load_and_unwrap_dek(
            &dir,
            "file.qvdk",
            &wrapping_key,
            &vault_id(),
            &file_id(),
            &wrapping_key.key_id(),
        )
        .unwrap();
        assert_eq!(recovered_dek.key_id(), expected_key_id);

        let reopened_alloc = NonceAllocator::open(
            &dir,
            "chunk.qvnc",
            &vault_id(),
            &recovered_dek.key_id(),
            NonceDomain::FileChunk,
        )
        .unwrap();
        assert_eq!(reopened_alloc.next_counter().unwrap(), 1);

        let src2 = dir.join("p2.bin");
        fs::write(&src2, b"second version").unwrap();
        encrypt_file(
            &src2,
            &dir,
            "f2.qvlt",
            &recovered_dek,
            &reopened_alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();
        assert_eq!(reopened_alloc.next_counter().unwrap(), 2);

        decrypt_file(
            &dir.join("f1.qvlt"),
            &dir,
            "d1.bin",
            &recovered_dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        decrypt_file(
            &dir.join("f2.qvlt"),
            &dir,
            "d2.bin",
            &recovered_dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap();
        assert_eq!(fs::read(dir.join("d1.bin")).unwrap(), b"first version");
        assert_eq!(fs::read(dir.join("d2.bin")).unwrap(), b"second version");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn later_chunk_authentication_failure_never_publishes_file_output() {
        let dir = temp_dir();
        let dek = DataEncryptionKey::generate().unwrap();
        let alloc = make_chunk_allocator(&dir, "chunk.qvnc", &dek);

        // 3 chunks with MIN_CHUNK_SIZE=4096
        let plaintext = deterministic_data((MIN_CHUNK_SIZE as usize) * 2 + 500);
        let src_path = dir.join("plain.bin");
        fs::write(&src_path, &plaintext).unwrap();

        encrypt_file(
            &src_path,
            &dir,
            "data.qvlt",
            &dek,
            &alloc,
            vault_id(),
            file_id(),
            MIN_CHUNK_SIZE,
        )
        .unwrap();

        // Corrupt a byte inside chunk 2 (the final chunk) while leaving chunks 0 and 1 intact
        let mut bytes = fs::read(dir.join("data.qvlt")).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x42;
        fs::write(dir.join("tampered_later.qvlt"), &bytes).unwrap();

        // decrypt_file must fail and publish NO partial plaintext
        let err = decrypt_file(
            &dir.join("tampered_later.qvlt"),
            &dir,
            "never_published.bin",
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));
        assert!(!dir.join("never_published.bin").exists());
        assert_eq!(count_temp_files(&dir), 0);

        // decrypt_stream writes earlier authenticated chunks to generic Write sinks before failing on chunk 2
        let mut stream_out = Vec::new();
        let err = decrypt_stream(
            &mut Cursor::new(&bytes),
            &mut stream_out,
            &dek,
            &vault_id(),
            &file_id(),
        )
        .unwrap_err();
        assert!(matches!(err, FileCryptoError::Authentication));
        assert_eq!(stream_out.len(), (MIN_CHUNK_SIZE as usize) * 2);

        fs::remove_dir_all(&dir).unwrap();
    }
}
