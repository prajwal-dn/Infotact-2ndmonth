#include <oqs/oqs.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Fixed standardized parameter-set sizes. Runtime OQS sizes are checked too. */
#define QV_MLKEM768_PUBLIC_KEY_LEN 1184
#define QV_MLKEM768_SECRET_KEY_LEN 2400
#define QV_MLKEM768_CIPHERTEXT_LEN 1088
#define QV_MLKEM768_SHARED_SECRET_LEN 32
#define QV_MLDSA65_PUBLIC_KEY_LEN 1952
#define QV_MLDSA65_SECRET_KEY_LEN 4032
#define QV_MLDSA65_SIGNATURE_LEN 3309

int qv_mlkem768_available(void) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return 0;
    int available = kem->length_public_key == QV_MLKEM768_PUBLIC_KEY_LEN &&
                    kem->length_secret_key == QV_MLKEM768_SECRET_KEY_LEN &&
                    kem->length_ciphertext == QV_MLKEM768_CIPHERTEXT_LEN &&
                    kem->length_shared_secret == QV_MLKEM768_SHARED_SECRET_LEN;
    OQS_KEM_free(kem);
    return available;
}

int qv_mldsa65_available(void) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return 0;
    int available = sig->length_public_key == QV_MLDSA65_PUBLIC_KEY_LEN &&
                    sig->length_secret_key == QV_MLDSA65_SECRET_KEY_LEN &&
                    sig->length_signature == QV_MLDSA65_SIGNATURE_LEN;
    OQS_SIG_free(sig);
    return available;
}

int qv_mlkem768_keypair(uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return 1;
    int result = 2;
    if (pk == NULL || sk == NULL || pk_len != kem->length_public_key ||
        sk_len != kem->length_secret_key || pk_len != QV_MLKEM768_PUBLIC_KEY_LEN ||
        sk_len != QV_MLKEM768_SECRET_KEY_LEN) goto cleanup;
    result = OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS ? 0 : 3;
cleanup:
    if (result != 0 && sk != NULL && sk_len > 0) OQS_MEM_cleanse(sk, sk_len);
    OQS_KEM_free(kem);
    return result;
}

int qv_mlkem768_encaps(uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len,
                       const uint8_t *pk, size_t pk_len) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return 1;
    int result = 2;
    if (ct == NULL || ss == NULL || pk == NULL || ct_len != kem->length_ciphertext ||
        ss_len != kem->length_shared_secret || pk_len != kem->length_public_key ||
        ct_len != QV_MLKEM768_CIPHERTEXT_LEN || ss_len != QV_MLKEM768_SHARED_SECRET_LEN ||
        pk_len != QV_MLKEM768_PUBLIC_KEY_LEN) goto cleanup;
    result = OQS_KEM_encaps(kem, ct, ss, pk) == OQS_SUCCESS ? 0 : 3;
cleanup:
    if (result != 0 && ss != NULL && ss_len > 0) OQS_MEM_cleanse(ss, ss_len);
    OQS_KEM_free(kem);
    return result;
}

int qv_mlkem768_decaps(uint8_t *ss, size_t ss_len, const uint8_t *ct, size_t ct_len,
                       const uint8_t *sk, size_t sk_len) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return 1;
    int result = 2;
    if (ss == NULL || ct == NULL || sk == NULL || ss_len != kem->length_shared_secret ||
        ct_len != kem->length_ciphertext || sk_len != kem->length_secret_key ||
        ss_len != QV_MLKEM768_SHARED_SECRET_LEN || ct_len != QV_MLKEM768_CIPHERTEXT_LEN ||
        sk_len != QV_MLKEM768_SECRET_KEY_LEN) goto cleanup;
    result = OQS_KEM_decaps(kem, ss, ct, sk) == OQS_SUCCESS ? 0 : 3;
cleanup:
    if (result != 0 && ss != NULL && ss_len > 0) OQS_MEM_cleanse(ss, ss_len);
    OQS_KEM_free(kem);
    return result;
}

int qv_mldsa65_keypair(uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return 1;
    int result = 2;
    if (pk == NULL || sk == NULL || pk_len != sig->length_public_key ||
        sk_len != sig->length_secret_key || pk_len != QV_MLDSA65_PUBLIC_KEY_LEN ||
        sk_len != QV_MLDSA65_SECRET_KEY_LEN) goto cleanup;
    result = OQS_SIG_keypair(sig, pk, sk) == OQS_SUCCESS ? 0 : 3;
cleanup:
    if (result != 0 && sk != NULL && sk_len > 0) OQS_MEM_cleanse(sk, sk_len);
    OQS_SIG_free(sig);
    return result;
}

int qv_mldsa65_sign(uint8_t *signature, size_t *signature_len, size_t signature_cap,
                    const uint8_t *message, size_t message_len,
                    const uint8_t *sk, size_t sk_len) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return 1;
    int result = 2;
    if (signature == NULL || signature_len == NULL || sk == NULL ||
        (message == NULL && message_len != 0) || sk_len != sig->length_secret_key ||
        sk_len != QV_MLDSA65_SECRET_KEY_LEN || signature_cap < sig->length_signature ||
        sig->length_signature != QV_MLDSA65_SIGNATURE_LEN) goto cleanup;
    result = OQS_SIG_sign(sig, signature, signature_len, message, message_len, sk) == OQS_SUCCESS ? 0 : 3;
    if (result != 0 || *signature_len > signature_cap) {
        OQS_MEM_cleanse(signature, signature_cap);
        if (result == 0) result = 4;
    }
cleanup:
    OQS_SIG_free(sig);
    return result;
}

int qv_mldsa65_verify(const uint8_t *message, size_t message_len,
                      const uint8_t *signature, size_t signature_len,
                      const uint8_t *pk, size_t pk_len) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return 1;
    int result = 2;
    if (pk == NULL || signature == NULL || (message == NULL && message_len != 0) ||
        pk_len != sig->length_public_key || pk_len != QV_MLDSA65_PUBLIC_KEY_LEN ||
        signature_len > sig->length_signature || signature_len == 0) goto cleanup;
    result = OQS_SIG_verify(sig, message, message_len, signature, signature_len, pk) == OQS_SUCCESS ? 0 : 3;
cleanup:
    OQS_SIG_free(sig);
    return result;
}

int qv_mlkem768_self_test(void) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return 1;

    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *sk = malloc(kem->length_secret_key);
    uint8_t *ct = malloc(kem->length_ciphertext);
    uint8_t *ss1 = malloc(kem->length_shared_secret);
    uint8_t *ss2 = malloc(kem->length_shared_secret);

    int result = 2;
    if (!pk || !sk || !ct || !ss1 || !ss2) goto cleanup;

    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        result = 3; goto cleanup;
    }
    if (OQS_KEM_encaps(kem, ct, ss1, pk) != OQS_SUCCESS) {
        result = 4; goto cleanup;
    }
    if (OQS_KEM_decaps(kem, ss2, ct, sk) != OQS_SUCCESS) {
        result = 5; goto cleanup;
    }

    result = memcmp(ss1, ss2, kem->length_shared_secret) == 0 ? 0 : 6;

cleanup:
    if (sk) OQS_MEM_cleanse(sk, kem->length_secret_key);
    if (ss1) OQS_MEM_cleanse(ss1, kem->length_shared_secret);
    if (ss2) OQS_MEM_cleanse(ss2, kem->length_shared_secret);
    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    OQS_KEM_free(kem);
    return result;
}

/* ML-DSA-65 C-level self-test for the Rust FFI bridge. */
int qv_mldsa65_self_test(void) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return 10;

    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature);

    int result = 11;
    if (!pk || !sk || !signature) goto cleanup;

    static const uint8_t message[] = "QuantumVault ML-DSA-65 Rust FFI test";
    static const uint8_t altered[] = "QuantumVault ML-DSA-65 altered test";
    size_t signature_len = 0;

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) {
        result = 12;
        goto cleanup;
    }

    if (OQS_SIG_sign(sig, signature, &signature_len,
                     message, sizeof(message) - 1, sk) != OQS_SUCCESS) {
        result = 13;
        goto cleanup;
    }

    if (signature_len > sig->length_signature) {
        result = 16;
        goto cleanup;
    }

    if (OQS_SIG_verify(sig, message, sizeof(message) - 1,
                       signature, signature_len, pk) != OQS_SUCCESS) {
        result = 14;
        goto cleanup;
    }

    if (OQS_SIG_verify(sig, altered, sizeof(altered) - 1,
                       signature, signature_len, pk) == OQS_SUCCESS) {
        result = 15;
        goto cleanup;
    }

    result = 0;

cleanup:
    if (sk) OQS_MEM_cleanse(sk, sig->length_secret_key);
    free(pk);
    free(sk);
    free(signature);
    OQS_SIG_free(sig);
    return result;
}
