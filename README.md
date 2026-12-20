# QuantumVault

**A Post-Quantum Cryptography Powered Linux FUSE Filesystem Prototype**

[![Live Frontend Showcase](https://img.shields.io/badge/Frontend-GitHub%20Pages-171717?style=flat-square)](https://prajwal-dn.github.io/Infotact-2ndmonth/)
[![Language](https://img.shields.io/badge/Rust-Edition%202024-A58A5A?style=flat-square)](#technology-stack)
[![FUSE](https://img.shields.io/badge/FUSE-3-555650?style=flat-square)](#prerequisites)

QuantumVault is an educational encrypted virtual filesystem prototype written in Rust. It mounts a standard POSIX directory via FUSE while storing opaque, independently encrypted and authenticated records on disk—combining **ML-KEM-768** key establishment, **ML-DSA-65** digital signatures, **Argon2id**, **HKDF-SHA-256**, and chunked **AES-256-GCM** encryption.

> **Project Status:** Educational internship prototype (Infotact Month 2, Group 1). It has not been independently audited or certified for production use.

---

## Key Capabilities

- **Encrypted FUSE Filesystem (`quantumvault/`):** Supports `lookup`, `getattr`, `readdir`, `open`, `create`, `read`, `write`, `flush`, `fsync`, `release`, `setattr` (truncate/extend), `mkdir`, `rmdir`, `rename`, and `unlink` backed by opaque on-disk records.
- **Post-Quantum Key Establishment (`ML-KEM-768`):** Encapsulates/decapsulates shared secret material via `liboqs` (`0.16.0`) C/Rust FFI to derive the DEK-wrapping key.
- **Post-Quantum Digital Signatures (`ML-DSA-65`):** Signs and verifies encrypted `.qvlt` backing records to detect tampering prior to AES-GCM decryption.
- **Per-File Data Encryption Keys (`.qvdk`):** Every file receives an independent 256-bit DEK wrapped with AES-256-GCM and stored in `SecretBytes` (zeroized on drop).
- **Chunked Authenticated Encryption (`.qvlt`):** Streams files in bounded chunks (`4 KiB–16 MiB`) with per-chunk AAD binding (`version`, `vault_id`, `file_id`, `chunk_size`, `chunk_index`, `plaintext_len`, `is_final`) and authenticated empty-file headers.
- **Crash-Safe Persistent Nonces (`.qvnc`):** 96-bit nonces (`32-bit prefix || 64-bit counter`) durably reserved via atomic write-and-rename + `fsync` + Unix `flock(LOCK_EX)` before encryption.
- **Authenticated Vault Manifest (`.qvvt` / `.qvmf`):** Password-protected Argon2id unlock, revision-checked manifest updates, and fail-closed reconciliation.
- **Interactive Frontend & Standalone Lab:** React + Vite + TypeScript showcase deployed at [prajwal-dn.github.io/Infotact-2ndmonth](https://prajwal-dn.github.io/Infotact-2ndmonth/), paired with a local Rust lab binary (`quantumvault-lab`) and CLI demo (`quantumvault-demo`).

---

## Architecture

```mermaid
flowchart TD
    App[Applications / POSIX I/O] --> Fuse[FUSE Mountpoint]
    Fuse --> EFS[EncryptedQuantumVaultFs]
    EFS --> Store[EncryptedBackingStore]
    Store --> Manifest[Authenticated Manifest .qvmf]
    Store --> Records[Opaque .qvlt / .qvdk / .qvnc]

    Pass[User Password] --> Argon[Argon2id]
    Argon -->|Protects private keys & manifest| Manifest
    KEM[ML-KEM-768] -->|Shared secret| HKDF[HKDF-SHA-256]
    HKDF -->|DekWrappingKey| DEK[Per-File 256-bit DEK]
    DEK -->|AES-256-GCM chunks| Records
    Nonce[Persistent NonceAllocator] -->|Durable reservation| Records
    DSA[ML-DSA-65] -->|Signs & verifies records| Records
```

---

## Cryptographic Primitives

| Component | Role in QuantumVault |
|---|---|
| **ML-KEM-768** | Post-quantum KEM (`liboqs`) for vault shared-secret establishment; private key protected at rest in `.qvpk`. |
| **ML-DSA-65** | Post-quantum signatures (`liboqs`) over encrypted `.qvlt` record digests; verified before decryption. |
| **Argon2id** | Memory-hard password-based KDF (`64 MiB`, `3` iterations, `1` lane) for vault unlock and private-key protection. |
| **HKDF-SHA-256** | Domain-separated subkey derivation (`VaultMaster`, `ManifestProtection`, `DekWrapping`, etc.). |
| **AES-256-GCM** | Authenticated encryption for `.qvpk` keys, `.qvmf` manifest, `.qvdk` wrapped DEKs, and `.qvlt` file chunks. |
| **zeroize / `SecretBytes`** | Automatic zeroization of sensitive key and plaintext buffers on drop; redacted `Debug` formatting. |

---

## Repository Structure

```text
Infotact-2ndmonth/
├── .github/workflows/          # GitHub Pages deployment workflow
└── quantumvault/               # Main Rust crate & frontend workspace
    ├── src/
    │   ├── crypto/             # liboqs C/Rust FFI boundary (ML-KEM-768, ML-DSA-65)
    │   ├── key_manager/        # Argon2id, HKDF-SHA-256, SecretBytes, .qvpk storage
    │   ├── nonce/              # Crash-safe persistent AES-GCM nonce allocator (.qvnc)
    │   ├── dek/                # Per-file 256-bit DEK wrapping & recovery (.qvdk)
    │   ├── file_crypto/        # Streaming chunked AES-256-GCM (.qvlt)
    │   ├── vault/              # Vault init, unlock, lock & authenticated manifest (.qvvt/.qvmf)
    │   ├── filesystem/         # FUSE implementation & EncryptedBackingStore
    │   ├── storage/            # Atomic file creation/replacement & fsync primitives
    │   └── bin/                # quantumvault CLI, mount, demo, and lab binaries
    ├── scripts/                # Kali Linux FUSE mount/remount & tamper acceptance scripts
    ├── docs/                   # Architecture, file-format, and milestone documentation
    └── frontend/               # React + TypeScript + Tailwind showcase & Live Lab UI
```

---

## Quick Start (Linux / Kali)

### Prerequisites

- Rust & Cargo (Edition 2024)
- `build-essential`, `pkg-config`, `libfuse3-dev`, `fuse3`, `expect`
- `liboqs` `0.16.0` installed under `/usr/local/include` and `/usr/local/lib` (see [quantumvault/docs/day5-liboqs-setup.md](quantumvault/docs/day5-liboqs-setup.md))

```bash
sudo apt update
sudo apt install build-essential pkg-config libfuse3-dev fuse3 expect
```

### Build & Test

```bash
cd quantumvault
cargo build --all-targets
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets -- --test-threads=2
```

### Run Standalone Encryption Demo

```bash
cd quantumvault
cargo run --bin quantumvault-demo -- docs/architecture.md
```

### Mount an Encrypted Vault

```bash
cd quantumvault
mkdir -p "$HOME/quantumvault-vault" "$HOME/quantumvault-mount"
cargo run --bin quantumvault -- init "$HOME/quantumvault-vault"
cargo run --bin quantumvault -- mount "$HOME/quantumvault-vault" "$HOME/quantumvault-mount"
```

Unmount cleanly when done:

```bash
cargo run --bin quantumvault -- unmount "$HOME/quantumvault-mount"
```

### Run the Frontend Showcase

```bash
cd quantumvault/frontend
npm ci
npm run dev
```

*(To connect **Live mode** on `http://localhost:5173/` to the local Rust encryption engine, also run `cargo run --bin quantumvault-lab` from `quantumvault/`.)*

---

## Known Security Limitations

- **Full Backing-Store Snapshot Rollback:** Local `.qvnc` / `.qvmf` persistence detects runtime rollback and bit-flips, but cannot detect an attacker restoring an older snapshot of the entire backing directory without an external trusted anchor.
- **Unkeyed Nonce Checksum:** `.qvnc` uses an unkeyed SHA-256 checksum for accidental corruption detection; protect the backing directory against untrusted local writes.
- **Buffered Writes:** FUSE writes buffer dirty file contents in memory until `flush`, `fsync`, `release`, or clean unmount; an abrupt crash before commit can lose uncommitted in-memory writes.
- **Unix File Locking:** Cross-process `flock(LOCK_EX)` advisory locks apply to Unix targets only.

---

## Documentation

- [Crate README & Detailed CLI Guide](quantumvault/README.md)
- [System Architecture](quantumvault/docs/architecture.md)
- [Binary File & Metadata Formats](quantumvault/docs/file-format.md)
- [Key Management Design](quantumvault/docs/key-management-design.md)
- [Vault & Manifest Specification](quantumvault/docs/vault-manifest.md)
- [Encrypted Backing Store](quantumvault/docs/encrypted-backing-store.md)
- [API Contract](quantumvault/docs/api-contract.md)
