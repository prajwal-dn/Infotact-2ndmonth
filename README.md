<div align="center">

# 🔐 QuantumVault

### Post-Quantum Cryptography Powered Encrypted Linux FUSE Filesystem

![Rust](https://img.shields.io/badge/RUST-EDITION%202024-000000?style=for-the-badge&logo=rust&logoColor=white)
![FUSE](https://img.shields.io/badge/FUSE-3.X-2E7D32?style=for-the-badge&logo=linux&logoColor=white)
![liboqs](https://img.shields.io/badge/LIBOQS-0.16.0-6A1B9A?style=for-the-badge)
![AES-256-GCM](https://img.shields.io/badge/AES--256--GCM-AEAD-1565C0?style=for-the-badge)
![Frontend](https://img.shields.io/badge/FRONTEND-REACT%20%2B%20VITE-0288D1?style=for-the-badge&logo=react&logoColor=white)

### [🚀 Live Demo →](https://prajwal-dn.github.io/Infotact-2ndmonth/)

*Securing local storage against both classical and Harvest Now, Decrypt Later (HNDL) threats — combining ML-KEM-768, ML-DSA-65, Argon2id, HKDF-SHA-256, and chunked AES-256-GCM inside a Rust FUSE filesystem.*

</div>

---

## ✨ Highlights

- **Transparent Encrypted FUSE Mount:** Implements `lookup`, `getattr`, `readdir`, `open`, `create`, `read`, `write`, `flush`, `fsync`, `release`, `setattr` (truncate/extend), `mkdir`, `rmdir`, `rename`, and `unlink` over opaque encrypted records.
- **Post-Quantum Key Establishment (`ML-KEM-768`):** Establishes vault shared-secret material through a narrow `liboqs` C/Rust FFI boundary to derive the DEK-wrapping key.
- **Post-Quantum Record Signatures (`ML-DSA-65`):** Signs and verifies encrypted `.qvlt` records before decryption so unauthorized backing-store tampering fails closed.
- **Per-File Data Encryption Keys (`.qvdk`):** Generates an independent 256-bit DEK for every file, wrapped with AES-256-GCM and protected in zeroized `SecretBytes` memory.
- **Chunked Authenticated Encryption (`.qvlt`):** Streams data in bounded chunks (`4 KiB – 16 MiB`) with per-chunk AAD binding and authenticated empty-file headers.
- **Crash-Safe Persistent Nonces (`.qvnc`):** Reserves 96-bit nonces (`32-bit prefix || 64-bit counter`) via atomic write-and-rename, `fsync`, and Unix `flock(LOCK_EX)` before encryption.
- **Password-Protected Vault & Manifest (`.qvvt` / `.qvmf`):** Argon2id unlock, revision-checked manifest updates, and fail-closed crash reconciliation.
- **Interactive Web Showcase & Local Lab:** React + Vite + TypeScript site on GitHub Pages with an interactive bending-grid UI, browser simulation, and opt-in local Rust lab API (`quantumvault-lab`).

---

## 🏗️ System Architecture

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

## 🔑 Cryptographic Stack

| Primitive | Purpose in QuantumVault |
|---|---|
| **ML-KEM-768** | Post-quantum KEM (`liboqs`) for vault shared-secret establishment; private key encrypted at rest in `.qvpk`. |
| **ML-DSA-65** | Post-quantum digital signatures (`liboqs`) over encrypted `.qvlt` record digests; verified prior to decryption. |
| **Argon2id** | Memory-hard password KDF (`64 MiB`, `3` iterations, `1` lane) for vault unlock and private-key protection. |
| **HKDF-SHA-256** | Domain-separated subkey derivation (`VaultMaster`, `ManifestProtection`, `DekWrapping`). |
| **AES-256-GCM** | Authenticated encryption for `.qvpk` keys, `.qvmf` manifest, `.qvdk` wrapped DEKs, and `.qvlt` chunks. |
| **zeroize / `SecretBytes`** | Automatic memory zeroization on drop and redacted `Debug` output for all secret buffers. |

---

## 📂 Repository Layout

```text
Infotact-2ndmonth/
├── .github/workflows/          # GitHub Pages automated deployment workflow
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
    └── frontend/               # React + TypeScript + Vite showcase & Live Lab UI
```

---

## ⚡ Quick Start (Linux / Kali)

### 1. Prerequisites

- Rust & Cargo (Edition 2024)
- `build-essential`, `pkg-config`, `libfuse3-dev`, `fuse3`, `expect`
- `liboqs` `0.16.0` under `/usr/local/include` and `/usr/local/lib` (see [quantumvault/docs/day5-liboqs-setup.md](quantumvault/docs/day5-liboqs-setup.md))

```bash
sudo apt update
sudo apt install build-essential pkg-config libfuse3-dev fuse3 expect
```

### 2. Build & Verify

```bash
cd quantumvault
cargo build --all-targets
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets -- --test-threads=2
```

### 3. Run Standalone Encryption Demo

```bash
cd quantumvault
cargo run --bin quantumvault-demo -- docs/architecture.md
```

### 4. Mount an Encrypted Vault

```bash
cd quantumvault
mkdir -p "$HOME/quantumvault-vault" "$HOME/quantumvault-mount"
cargo run --bin quantumvault -- init "$HOME/quantumvault-vault"
cargo run --bin quantumvault -- mount "$HOME/quantumvault-vault" "$HOME/quantumvault-mount"
```

Unmount cleanly:

```bash
cargo run --bin quantumvault -- unmount "$HOME/quantumvault-mount"
```

### 5. Run the Frontend Locally

```bash
cd quantumvault/frontend
npm ci
npm run dev
```

*(To connect **Live mode** at `http://localhost:5173/` to the local Rust encryption engine, also run `cargo run --bin quantumvault-lab` from `quantumvault/`.)*

---

## 🛡️ Security Limitations & Disclaimer

- **Educational Prototype:** Developed for Infotact Internship (Month 2, Group 1); not formally audited or certified for production deployment.
- **No Full Backing-Store Snapshot Rollback Protection:** Local `.qvnc` / `.qvmf` persistence detects runtime rollback and bit-flips, but cannot detect restoring an older snapshot of the entire backing directory without an external trusted anchor.
- **Unkeyed Nonce Checksum:** `.qvnc` uses an unkeyed SHA-256 checksum for accidental corruption detection; protect the backing directory against untrusted local writes.
- **Buffered Writes:** FUSE writes buffer dirty file contents in memory until `flush`, `fsync`, `release`, or clean unmount.
- **Unix File Locking:** Cross-process `flock(LOCK_EX)` advisory locks apply to Unix targets only.

---

## 📚 Documentation

- [Crate README & Detailed CLI Guide](quantumvault/README.md)
- [System Architecture](quantumvault/docs/architecture.md)
- [Binary File & Metadata Formats](quantumvault/docs/file-format.md)
- [Key Management Design](quantumvault/docs/key-management-design.md)
- [Vault & Manifest Specification](quantumvault/docs/vault-manifest.md)
- [Encrypted Backing Store](quantumvault/docs/encrypted-backing-store.md)
- [API Contract](quantumvault/docs/api-contract.md)

---

<div align="center">

**QuantumVault — Post-Quantum Cryptography Powered Secure Filesystem**

</div>
