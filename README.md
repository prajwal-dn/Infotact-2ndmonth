# 🔐 QuantumVault
### A Post-Quantum Cryptography Powered Secure Filesystem

**QuantumVault** is a secure local filesystem designed to protect sensitive files against both present-day cyber threats and emerging quantum computing attacks.

Built around post-quantum cryptography, QuantumVault aims to provide encrypted file storage, secure key management, authenticated data access, and long-term confidentiality.

It addresses the **Harvest Now, Decrypt Later (HNDL)** threat, where attackers collect encrypted information today with the intention of decrypting it using future quantum computing capabilities.

---

## 🎯 Our Vision

To build a privacy-focused filesystem where files are automatically encrypted, cryptographic keys are securely managed, and sensitive data remains protected throughout its lifecycle.

QuantumVault aims to bring post-quantum security directly to the local filesystem, making advanced cryptographic protection part of everyday file storage.

---

## ✨ Core Features

- **Post-Quantum Key Exchange:** Secure key establishment using ML-KEM-768.
- **Post-Quantum Digital Signatures:** Data authenticity and verification using ML-DSA-65.
- **Transparent File Encryption:** Automatic encryption and decryption through a filesystem interface.
- **Per-File Encryption Keys:** Independent Data Encryption Keys (DEKs) for individual files.
- **Authenticated Encryption:** AES-256-GCM to protect file confidentiality and integrity.
- **Secure Key Derivation:** Argon2id and HKDF-SHA-256 for password-based and cryptographic key derivation.
- **Persistent Nonce Management:** Prevents AES-GCM nonce reuse across operations and restarts.
- **Secure Key Storage:** Protected cryptographic key records with recovery support.
- **Filesystem Integration:** Linux-based filesystem access through FUSE.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User / Applications] --> B[QuantumVault Filesystem]
    B --> C[FUSE Interface]
    C --> D[File Management Engine]

    D --> E[Key Management]
    D --> F[Encryption Engine]
    D --> G[Metadata Management]

    E --> H[ML-KEM-768]
    E --> I[ML-DSA-65]
    E --> J[Argon2id / HKDF]

    F --> K[Per-File DEK]
    K --> L[AES-256-GCM]
    L --> M[Encrypted File Storage]

    G --> N[Secure Metadata]
    F --> O[Persistent Nonce Manager]
```

---

## 🔑 Cryptographic Technologies

| Algorithm | Purpose |
|---|---|
| ML-KEM-768 | Post-quantum key encapsulation |
| ML-DSA-65 | Post-quantum digital signatures |
| AES-256-GCM | Authenticated file encryption |
| HKDF-SHA-256 | Cryptographic key derivation |
| Argon2id | Password-based key derivation |
| SHA-256 | Hashing and integrity support |

---

## 🔄 How QuantumVault Works

1. **Vault Initialization:** The user creates a secure vault and establishes the required cryptographic keys.
2. **Key Establishment:** ML-KEM-768 supports post-quantum shared-secret establishment.
3. **File Creation:** QuantumVault generates an independent encryption key for each file.
4. **File Encryption:** File contents are encrypted using authenticated encryption.
5. **Secure Storage:** Encrypted files and protected metadata are stored locally.
6. **File Access:** Authorized access triggers key recovery, authentication, and decryption.
7. **Integrity Verification:** Authentication checks help detect unauthorized modifications.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Rust | Core filesystem and security logic |
| C | Cryptographic library integration |
| liboqs | Post-quantum cryptographic algorithms |
| FUSE 3 | Linux filesystem integration |
| AES-GCM | File encryption |
| Cargo | Build and dependency management |
| Linux | Target operating system |

---

## 🔒 Security by Design

QuantumVault is designed around the following principles:

- Independent encryption keys for individual files.
- Authenticated encryption to detect unauthorized modifications.
- Persistent nonce allocation to prevent accidental nonce reuse.
- Protected private-key storage.
- Secure memory handling and secret zeroization.
- Strict validation of encrypted records and metadata.
- Fail-closed behavior when authentication or recovery fails.

---

## 🌍 Future Vision

QuantumVault aims to evolve into a complete post-quantum secure storage solution featuring:

- Transparent filesystem-level encryption.
- Secure file sharing using post-quantum cryptography.
- Cryptographic identity and file authenticity verification.
- Secure key rotation and recovery.
- Tamper detection and robust crash recovery.
- A user-friendly vault management interface.

---

## 👥 Project Information

**Project:** QuantumVault  
**Category:** Cybersecurity | Post-Quantum Cryptography | Secure Storage  
**Program:** Infotact Internship — Month 2, Group 1  
**Language:** Rust

---

## 📜 Disclaimer

QuantumVault is an experimental research project. Its design explores post-quantum cryptographic protection but does not guarantee immunity against all current or future attacks. It is not formally audited or certified for production deployment.

---

<p align="center">
  <b>QuantumVault — Securing Today's Data for Tomorrow's World.</b>
</p>
