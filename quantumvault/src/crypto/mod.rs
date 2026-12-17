//! Initial liboqs FFI smoke-test bridges.
//! These are validation functions, not production key-management APIs.

use zeroize::Zeroize;

use crate::key_manager::SecretBytes;

pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
pub const MLKEM768_PRIVATE_KEY_LEN: usize = 2400;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub const MLKEM768_SHARED_SECRET_LEN: usize = 32;
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
pub const MLDSA65_PRIVATE_KEY_LEN: usize = 4032;
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

unsafe extern "C" {
    fn qv_mlkem768_available() -> i32;
    fn qv_mldsa65_available() -> i32;
    fn qv_mlkem768_self_test() -> i32;
    fn qv_mldsa65_self_test() -> i32;
    fn qv_mlkem768_keypair(pk: *mut u8, pk_len: usize, sk: *mut u8, sk_len: usize) -> i32;
    fn qv_mlkem768_encaps(
        ct: *mut u8,
        ct_len: usize,
        ss: *mut u8,
        ss_len: usize,
        pk: *const u8,
        pk_len: usize,
    ) -> i32;
    fn qv_mlkem768_decaps(
        ss: *mut u8,
        ss_len: usize,
        ct: *const u8,
        ct_len: usize,
        sk: *const u8,
        sk_len: usize,
    ) -> i32;
    fn qv_mldsa65_keypair(pk: *mut u8, pk_len: usize, sk: *mut u8, sk_len: usize) -> i32;
    fn qv_mldsa65_sign(
        signature: *mut u8,
        signature_len: *mut usize,
        signature_cap: usize,
        message: *const u8,
        message_len: usize,
        sk: *const u8,
        sk_len: usize,
    ) -> i32;
    fn qv_mldsa65_verify(
        message: *const u8,
        message_len: usize,
        signature: *const u8,
        signature_len: usize,
        pk: *const u8,
        pk_len: usize,
    ) -> i32;
}

/// Reports whether liboqs provides the expected standardized ML-KEM-768 parameters.
pub fn mlkem768_available() -> bool {
    unsafe { qv_mlkem768_available() == 1 }
}

/// Reports whether liboqs provides the expected standardized ML-DSA-65 parameters.
pub fn mldsa65_available() -> bool {
    unsafe { qv_mldsa65_available() == 1 }
}

/// Generates an ML-KEM-768 pair. The private key is zeroized when dropped.
pub fn mlkem768_generate_keypair() -> Result<(Vec<u8>, SecretBytes), &'static str> {
    let mut public_key = vec![0; MLKEM768_PUBLIC_KEY_LEN];
    let mut private_key = vec![0; MLKEM768_PRIVATE_KEY_LEN];
    let result = unsafe {
        qv_mlkem768_keypair(
            public_key.as_mut_ptr(),
            public_key.len(),
            private_key.as_mut_ptr(),
            private_key.len(),
        )
    };
    if result != 0 {
        public_key.zeroize();
        private_key.zeroize();
        return Err("ML-KEM-768 key generation failed");
    }
    Ok((public_key, SecretBytes::new(private_key)))
}

/// Encapsulates a fresh ML-KEM-768 shared secret to `public_key`.
pub fn mlkem768_encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, SecretBytes), &'static str> {
    if public_key.len() != MLKEM768_PUBLIC_KEY_LEN {
        return Err("invalid ML-KEM-768 public-key length");
    }
    let mut ciphertext = vec![0; MLKEM768_CIPHERTEXT_LEN];
    let mut shared_secret = vec![0; MLKEM768_SHARED_SECRET_LEN];
    let result = unsafe {
        qv_mlkem768_encaps(
            ciphertext.as_mut_ptr(),
            ciphertext.len(),
            shared_secret.as_mut_ptr(),
            shared_secret.len(),
            public_key.as_ptr(),
            public_key.len(),
        )
    };
    if result != 0 {
        ciphertext.zeroize();
        shared_secret.zeroize();
        return Err("ML-KEM-768 encapsulation failed");
    }
    Ok((ciphertext, SecretBytes::new(shared_secret)))
}

/// Recovers the ML-KEM-768 shared secret from its ciphertext and private key.
pub fn mlkem768_decapsulate(
    ciphertext: &[u8],
    private_key: &[u8],
) -> Result<SecretBytes, &'static str> {
    if ciphertext.len() != MLKEM768_CIPHERTEXT_LEN || private_key.len() != MLKEM768_PRIVATE_KEY_LEN
    {
        return Err("invalid ML-KEM-768 input length");
    }
    let mut shared_secret = vec![0; MLKEM768_SHARED_SECRET_LEN];
    let result = unsafe {
        qv_mlkem768_decaps(
            shared_secret.as_mut_ptr(),
            shared_secret.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            private_key.as_ptr(),
            private_key.len(),
        )
    };
    if result != 0 {
        shared_secret.zeroize();
        return Err("ML-KEM-768 decapsulation failed");
    }
    Ok(SecretBytes::new(shared_secret))
}

/// Generates an ML-DSA-65 pair. The private key is zeroized when dropped.
pub fn mldsa65_generate_keypair() -> Result<(Vec<u8>, SecretBytes), &'static str> {
    let mut public_key = vec![0; MLDSA65_PUBLIC_KEY_LEN];
    let mut private_key = vec![0; MLDSA65_PRIVATE_KEY_LEN];
    let result = unsafe {
        qv_mldsa65_keypair(
            public_key.as_mut_ptr(),
            public_key.len(),
            private_key.as_mut_ptr(),
            private_key.len(),
        )
    };
    if result != 0 {
        public_key.zeroize();
        private_key.zeroize();
        return Err("ML-DSA-65 key generation failed");
    }
    Ok((public_key, SecretBytes::new(private_key)))
}

/// Signs a caller-defined, domain-separated message using ML-DSA-65.
pub fn mldsa65_sign(message: &[u8], private_key: &[u8]) -> Result<Vec<u8>, &'static str> {
    if private_key.len() != MLDSA65_PRIVATE_KEY_LEN {
        return Err("invalid ML-DSA-65 private-key length");
    }
    let mut signature = vec![0; MLDSA65_SIGNATURE_LEN];
    let mut signature_len = 0;
    let result = unsafe {
        qv_mldsa65_sign(
            signature.as_mut_ptr(),
            &mut signature_len,
            signature.len(),
            message.as_ptr(),
            message.len(),
            private_key.as_ptr(),
            private_key.len(),
        )
    };
    if result != 0 || signature_len > signature.len() {
        signature.zeroize();
        return Err("ML-DSA-65 signing failed");
    }
    signature.truncate(signature_len);
    Ok(signature)
}

/// Verifies an ML-DSA-65 signature over `message`.
pub fn mldsa65_verify(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), &'static str> {
    if public_key.len() != MLDSA65_PUBLIC_KEY_LEN
        || signature.is_empty()
        || signature.len() > MLDSA65_SIGNATURE_LEN
    {
        return Err("invalid ML-DSA-65 signature or public-key length");
    }
    let result = unsafe {
        qv_mldsa65_verify(
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
            public_key.as_ptr(),
            public_key.len(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err("ML-DSA-65 signature verification failed")
    }
}

/// Runs an ML-KEM-768 key generation, encapsulation and decapsulation test.
pub fn mlkem768_self_test() -> Result<(), &'static str> {
    let result = unsafe { qv_mlkem768_self_test() };

    match result {
        0 => Ok(()),
        1 => Err("ML-KEM-768 unavailable"),
        2 => Err("ML-KEM memory allocation failed"),
        3 => Err("ML-KEM key generation failed"),
        4 => Err("ML-KEM encapsulation failed"),
        5 => Err("ML-KEM decapsulation failed"),
        6 => Err("ML-KEM shared secrets did not match"),
        _ => Err("unknown ML-KEM FFI error"),
    }
}

/// Runs ML-DSA-65 key generation, signing and verification tests.
///
/// Secret key material remains inside the C shim and is cleansed before
/// memory is released. This is a self-test, not a production signing API.
pub fn mldsa65_self_test() -> Result<(), &'static str> {
    let result = unsafe { qv_mldsa65_self_test() };

    match result {
        0 => Ok(()),
        10 => Err("ML-DSA-65 unavailable"),
        11 => Err("ML-DSA memory allocation failed"),
        12 => Err("ML-DSA key generation failed"),
        13 => Err("ML-DSA signing failed"),
        14 => Err("ML-DSA valid signature verification failed"),
        15 => Err("ML-DSA accepted an altered message"),
        16 => Err("ML-DSA signature length exceeded buffer"),
        _ => Err("unknown ML-DSA FFI error"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn mlkem768_roundtrip_through_ffi() {
        crate::crypto::mlkem768_self_test().unwrap();
    }

    #[test]
    fn mlkem768_rust_key_api_round_trip() {
        let (public_key, private_key) = crate::crypto::mlkem768_generate_keypair().unwrap();
        let (ciphertext, encapsulated) = crate::crypto::mlkem768_encapsulate(&public_key).unwrap();
        let decapsulated =
            crate::crypto::mlkem768_decapsulate(&ciphertext, private_key.expose()).unwrap();
        assert_eq!(encapsulated.expose(), decapsulated.expose());
    }

    #[test]
    fn mldsa65_sign_verify_through_ffi() {
        crate::crypto::mldsa65_self_test().unwrap();
    }

    #[test]
    fn mldsa65_rust_key_api_rejects_modified_message() {
        let (public_key, private_key) = crate::crypto::mldsa65_generate_keypair().unwrap();
        let signature =
            crate::crypto::mldsa65_sign(b"signed content", private_key.expose()).unwrap();
        crate::crypto::mldsa65_verify(b"signed content", &signature, &public_key).unwrap();
        assert!(
            crate::crypto::mldsa65_verify(b"changed content", &signature, &public_key).is_err()
        );
    }
}
