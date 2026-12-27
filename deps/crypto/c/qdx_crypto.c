/*
 * qdx_crypto.c - OpenSSL shim for the `qdx.crypto` Blood package.
 *
 * Every export is a thin wrapper over libcrypto: callers own every input and
 * output buffer, the shim keeps no global state and does no I/O. Functions
 * return QDX_CRYPTO_OK (0) on success and a negative QDX_CRYPTO_E_* code on
 * failure.
 *
 * Secret material that must not outlive a failed call (a plaintext whose tag or
 * padding check failed, the private-key PEM buffer) is overwritten with
 * OPENSSL_cleanse before the function returns.
 *
 * Blood declares these in `extern service qdx.crypto.Openssl` (src/openssl.blood).
 */

#include <arpa/inet.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    QDX_CRYPTO_OK = 0,
    QDX_CRYPTO_E_ARG = -1,
    QDX_CRYPTO_E_RANDOM = -2,
    QDX_CRYPTO_E_DIGEST = -3,
    QDX_CRYPTO_E_SEAL = -4,
    QDX_CRYPTO_E_AUTH = -5,
    QDX_CRYPTO_E_PADDING = -6,
    QDX_CRYPTO_E_CERT = -7
};

#define QDX_CRYPTO_MD5_LEN 16
#define QDX_CRYPTO_SHA256_LEN 32
#define QDX_CRYPTO_GCM_TAG_LEN 16
#define QDX_CRYPTO_AES_BLOCK_LEN 16

/* Certificate profile of rcgen's `generate_simple_self_signed`, which `qdx` uses. */
#define QDX_CRYPTO_CERT_CN "qdx self signed cert"
#define QDX_CRYPTO_CERT_NOT_BEFORE "750101000000Z"  /* 1975-01-01T00:00:00Z as UTCTime */
#define QDX_CRYPTO_CERT_NOT_AFTER "40960101000000Z" /* 4096-01-01T00:00:00Z as GeneralizedTime */
#define QDX_CRYPTO_MAX_SANS 128
#define QDX_CRYPTO_MAX_SAN_LEN 255
/* Worst case "IP:" or "DNS:" entry plus its separator, then the final NUL. */
#define QDX_CRYPTO_SAN_LIST_CAP (QDX_CRYPTO_MAX_SANS * (5 + QDX_CRYPTO_MAX_SAN_LEN) + 1)

/* Fills `out` with `len` bytes from the CSPRNG. */
int qdx_crypto_rand_bytes(uint8_t *out, size_t len)
{
    if (len == 0) {
        return QDX_CRYPTO_OK;
    }
    if (out == NULL || len > (size_t)INT_MAX) {
        return QDX_CRYPTO_E_ARG;
    }
    return RAND_bytes(out, (int)len) == 1 ? QDX_CRYPTO_OK : QDX_CRYPTO_E_RANDOM;
}

/*
 * Returns 1 when `a` and `b` have the same length and content. Equal-length
 * inputs go through CRYPTO_memcmp, so the comparison time does not depend on
 * where the inputs differ. The lengths themselves are not treated as secret.
 */
int qdx_crypto_ct_eq(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    if (a_len != b_len) {
        return 0;
    }
    if (a_len == 0) {
        return 1;
    }
    if (a == NULL || b == NULL) {
        return 0;
    }
    return CRYPTO_memcmp(a, b, a_len) == 0 ? 1 : 0;
}

/* Writes the MD5 digest of `data` (16 bytes) to `out`. Used solely for PostgreSQL MD5 password authentication (code 5). */
int qdx_crypto_md5(const uint8_t *data, size_t len, uint8_t *out, size_t out_cap)
{
    static const uint8_t empty = 0;
    unsigned int out_len = 0;

    if (out == NULL || out_cap < QDX_CRYPTO_MD5_LEN || (data == NULL && len != 0)) {
        return QDX_CRYPTO_E_ARG;
    }
    if (!EVP_Digest(len == 0 ? &empty : data, len, out, &out_len, EVP_md5(), NULL)) {
        return QDX_CRYPTO_E_DIGEST;
    }
    return out_len == QDX_CRYPTO_MD5_LEN ? QDX_CRYPTO_OK : QDX_CRYPTO_E_DIGEST;
}

/* Writes the SHA-256 of `data` (32 bytes) to `out`. */
int qdx_crypto_sha256(const uint8_t *data, size_t len, uint8_t *out, size_t out_cap)
{
    static const uint8_t empty = 0;
    unsigned int out_len = 0;

    if (out == NULL || out_cap < QDX_CRYPTO_SHA256_LEN || (data == NULL && len != 0)) {
        return QDX_CRYPTO_E_ARG;
    }
    if (!EVP_Digest(len == 0 ? &empty : data, len, out, &out_len, EVP_sha256(), NULL)) {
        return QDX_CRYPTO_E_DIGEST;
    }
    return out_len == QDX_CRYPTO_SHA256_LEN ? QDX_CRYPTO_OK : QDX_CRYPTO_E_DIGEST;
}

/* A fresh AES-256-GCM context bound to `key` (32 bytes) and `nonce` (12 bytes), or NULL. */
static EVP_CIPHER_CTX *gcm_new(const uint8_t *key, const uint8_t *nonce, int encrypt)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok;

    if (ctx == NULL) {
        return NULL;
    }
    ok = (encrypt ? EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL)
                  : EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL))
         && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1
         && (encrypt ? EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce)
                     : EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce));
    if (!ok) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/*
 * Encrypts `plain` and writes `ciphertext || tag` (`plain_len` + 16 bytes) to
 * `out`, which must not overlap `plain`.
 */
int qdx_crypto_aes256_gcm_seal(const uint8_t *key, size_t key_len,
                               const uint8_t *nonce, size_t nonce_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *plain, size_t plain_len,
                               uint8_t *out, size_t out_cap)
{
    EVP_CIPHER_CTX *ctx = NULL;
    int chunk = 0;
    size_t written = 0;
    int rc = QDX_CRYPTO_E_SEAL;

    if (key == NULL || key_len != 32 || nonce == NULL || nonce_len != 12
        || (plain == NULL && plain_len != 0) || (aad == NULL && aad_len != 0)
        || aad_len > (size_t)INT_MAX || plain_len > (size_t)(INT_MAX - QDX_CRYPTO_GCM_TAG_LEN)
        || out == NULL || out_cap != plain_len + QDX_CRYPTO_GCM_TAG_LEN) {
        return QDX_CRYPTO_E_ARG;
    }
    ctx = gcm_new(key, nonce, 1);
    if (ctx == NULL) {
        return QDX_CRYPTO_E_SEAL;
    }
    if (aad_len != 0 && !EVP_EncryptUpdate(ctx, NULL, &chunk, aad, (int)aad_len)) {
        goto done;
    }
    if (plain_len != 0) {
        if (!EVP_EncryptUpdate(ctx, out, &chunk, plain, (int)plain_len)) {
            goto done;
        }
        written = (size_t)chunk;
    }
    if (!EVP_EncryptFinal_ex(ctx, out + written, &chunk)) {
        goto done;
    }
    written += (size_t)chunk;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, QDX_CRYPTO_GCM_TAG_LEN, out + written)) {
        goto done;
    }
    rc = QDX_CRYPTO_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    if (rc != QDX_CRYPTO_OK) {
        OPENSSL_cleanse(out, plain_len + QDX_CRYPTO_GCM_TAG_LEN);
    }
    return rc;
}

/*
 * Verifies and decrypts `sealed` (`ciphertext || 16-byte tag`), writing the
 * `sealed_len` - 16 plaintext bytes to `out`. On any failure the tag is
 * rejected and `out` is left zeroed, so unverified plaintext is never released.
 */
int qdx_crypto_aes256_gcm_open(const uint8_t *key, size_t key_len,
                               const uint8_t *nonce, size_t nonce_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *sealed, size_t sealed_len,
                               uint8_t *out, size_t out_cap)
{
    EVP_CIPHER_CTX *ctx = NULL;
    size_t cipher_len = 0;
    int chunk = 0;
    size_t written = 0;
    int rc = QDX_CRYPTO_E_AUTH;

    if (key == NULL || key_len != 32 || nonce == NULL || nonce_len != 12
        || (sealed == NULL && sealed_len != 0) || (aad == NULL && aad_len != 0)
        || aad_len > (size_t)INT_MAX || (out == NULL && out_cap != 0)) {
        return QDX_CRYPTO_E_ARG;
    }
    if (sealed_len < QDX_CRYPTO_GCM_TAG_LEN) {
        return QDX_CRYPTO_E_AUTH;
    }
    cipher_len = sealed_len - QDX_CRYPTO_GCM_TAG_LEN;
    if (out_cap != cipher_len) {
        return QDX_CRYPTO_E_ARG;
    }
    ctx = gcm_new(key, nonce, 0);
    if (ctx == NULL) {
        return QDX_CRYPTO_E_AUTH;
    }
    if (aad_len != 0 && !EVP_DecryptUpdate(ctx, NULL, &chunk, aad, (int)aad_len)) {
        goto done;
    }
    if (cipher_len != 0) {
        if (!EVP_DecryptUpdate(ctx, out, &chunk, sealed, (int)cipher_len)) {
            goto done;
        }
        written = (size_t)chunk;
    }
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, QDX_CRYPTO_GCM_TAG_LEN,
                             (void *)(sealed + cipher_len))) {
        goto done;
    }
    if (!EVP_DecryptFinal_ex(ctx, out + written, &chunk)) {
        goto done;
    }
    rc = QDX_CRYPTO_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    if (rc != QDX_CRYPTO_OK) {
        OPENSSL_cleanse(out, cipher_len);
    }
    return rc;
}

/*
 * Decrypts a whole number of AES blocks and strips PKCS#7 padding, writing at
 * most `cipher_len` plaintext bytes to `out` and their count to `out_len`.
 * On any failure `out` is left zeroed.
 */
int qdx_crypto_aes128_cbc_decrypt(const uint8_t *key, size_t key_len,
                                  const uint8_t *iv, size_t iv_len,
                                  const uint8_t *cipher, size_t cipher_len,
                                  uint8_t *out, size_t out_cap, size_t *out_len)
{
    EVP_CIPHER_CTX *ctx = NULL;
    int chunk = 0;
    int tail = 0;
    int rc = QDX_CRYPTO_E_PADDING;

    if (key == NULL || key_len != 16 || iv == NULL || iv_len != 16 || cipher == NULL
        || out == NULL || out_len == NULL || cipher_len > (size_t)INT_MAX
        || out_cap != cipher_len) {
        return QDX_CRYPTO_E_ARG;
    }
    if (cipher_len == 0 || cipher_len % QDX_CRYPTO_AES_BLOCK_LEN != 0) {
        return QDX_CRYPTO_E_PADDING;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return QDX_CRYPTO_E_PADDING;
    }
    if (!EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv)
        || !EVP_DecryptUpdate(ctx, out, &chunk, cipher, (int)cipher_len)
        || !EVP_DecryptFinal_ex(ctx, out + chunk, &tail)) {
        goto done;
    }
    *out_len = (size_t)chunk + (size_t)tail;
    rc = QDX_CRYPTO_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    if (rc != QDX_CRYPTO_OK) {
        OPENSSL_cleanse(out, cipher_len);
    }
    return rc;
}

/*
 * Formats the `\n`-separated `sans` as an X509V3 subjectAltName value in `list`
 * ("DNS:host,IP:address"): an entry that parses as an IP address becomes
 * `IP:`, any other entry `DNS:`. Returns 0 when there is no entry, or an entry
 * holds a character that X509V3 reads as list syntax, a space or a control
 * character.
 */
static int format_sans(const uint8_t *sans, size_t sans_len, char *list, size_t list_cap)
{
    size_t used = 0;
    size_t count = 0;
    const uint8_t *at = sans;
    const uint8_t * const end = sans + sans_len;

    while (at < end) {
        const uint8_t *line_end = memchr(at, '\n', (size_t)(end - at));
        const size_t len = line_end != NULL ? (size_t)(line_end - at) : (size_t)(end - at);
        char text[QDX_CRYPTO_MAX_SAN_LEN + 1];
        const char *prefix = "DNS:";
        struct in6_addr addr;
        size_t i;

        if (len == 0) {
            at += 1;
            continue;
        }
        if (len > QDX_CRYPTO_MAX_SAN_LEN || count >= QDX_CRYPTO_MAX_SANS) {
            return 0;
        }
        memcpy(text, at, len);
        text[len] = '\0';
        for (i = 0; i < len; i++) {
            const unsigned char c = (unsigned char)text[i];

            if (c <= 0x20 || c >= 0x7f || strchr(",+;\"\\@", c) != NULL) {
                return 0;
            }
        }
        if (inet_pton(AF_INET, text, &addr) == 1 || inet_pton(AF_INET6, text, &addr) == 1) {
            prefix = "IP:";
        }
        used += (size_t)snprintf(list + used, list_cap - used, "%s%s%s", count != 0 ? "," : "",
                                 prefix, text);
        if (used >= list_cap) {
            return 0;
        }
        count += 1;
        at = line_end != NULL ? line_end + 1 : end;
    }
    return count != 0;
}

/*
 * Generates an ECDSA P-256 key and a self-signed TLS certificate covering the
 * `\n`-separated `sans`, writing both as PEM text to `cert_out` and `key_out` and their byte
 * counts to `cert_len` and `key_len`. Every failure leaves both buffers zeroed.
 */
int qdx_crypto_self_signed_cert(const uint8_t *sans, size_t sans_len,
                                uint8_t *cert_out, size_t cert_cap, size_t *cert_len,
                                uint8_t *key_out, size_t key_cap, size_t *key_len)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    X509_NAME *subject = NULL;
    X509_EXTENSION *ext = NULL;
    BIO *cert_bio = NULL;
    BIO *key_bio = NULL;
    unsigned char *spki = NULL;
    BIGNUM *serial_bn = NULL;
    ASN1_INTEGER *serial_int = NULL;
    uint8_t digest[QDX_CRYPTO_SHA256_LEN];
    unsigned char serial[20];
    char *sans_value = NULL;
    char *cert_pem = NULL;
    char *key_pem = NULL;
    long cert_pem_len = 0;
    long key_pem_len = 0;
    long spki_len = 0;
    int rc = QDX_CRYPTO_E_CERT;

    if (sans == NULL || sans_len == 0 || cert_out == NULL || cert_len == NULL
        || key_out == NULL || key_len == NULL) {
        return QDX_CRYPTO_E_ARG;
    }
    sans_value = malloc(QDX_CRYPTO_SAN_LIST_CAP);
    if (sans_value == NULL) {
        return QDX_CRYPTO_E_CERT;
    }
    if (!format_sans(sans, sans_len, sans_value, QDX_CRYPTO_SAN_LIST_CAP)) {
        free(sans_value);
        return QDX_CRYPTO_E_ARG;
    }
    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    spki_len = pkey != NULL ? i2d_PUBKEY(pkey, NULL) : 0;
    cert = X509_new();
    subject = X509_NAME_new();
    if (pkey == NULL || spki_len <= 0 || cert == NULL || subject == NULL) {
        goto done;
    }

    /* Version 3, with a positive 20-byte serial derived from the public key. */
    if (X509_set_version(cert, 2) != 1 || X509_set_pubkey(cert, pkey) != 1
        || i2d_PUBKEY(pkey, &spki) != spki_len
        || qdx_crypto_sha256(spki, (size_t)spki_len, digest, sizeof(digest)) != QDX_CRYPTO_OK) {
        goto done;
    }
    memcpy(serial, digest, sizeof(serial));
    serial[0] &= 0x7f;
    serial_bn = BN_bin2bn(serial, (int)sizeof(serial), NULL);
    serial_int = BN_to_ASN1_INTEGER(serial_bn, NULL);
    if (serial_int == NULL || X509_set_serialNumber(cert, serial_int) != 1) {
        goto done;
    }
    if (X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                   (const unsigned char *)QDX_CRYPTO_CERT_CN, -1, -1, 0) != 1
        || X509_set_issuer_name(cert, subject) != 1
        || X509_set_subject_name(cert, subject) != 1
        || ASN1_TIME_set_string(X509_getm_notBefore(cert), QDX_CRYPTO_CERT_NOT_BEFORE) != 1
        || ASN1_TIME_set_string(X509_getm_notAfter(cert), QDX_CRYPTO_CERT_NOT_AFTER) != 1) {
        goto done;
    }
    ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_subject_alt_name, sans_value);
    if (ext == NULL || X509_add_ext(cert, ext, -1) != 1
        || X509_sign(cert, pkey, EVP_sha256()) == 0) {
        goto done;
    }

    cert_bio = BIO_new(BIO_s_mem());
    key_bio = BIO_new(BIO_s_mem());
    if (cert_bio == NULL || key_bio == NULL) {
        goto done;
    }
    if (PEM_write_bio_X509(cert_bio, cert) != 1
        || PEM_write_bio_PrivateKey(key_bio, pkey, NULL, NULL, 0, NULL, NULL) != 1) {
        goto done;
    }
    cert_pem_len = BIO_get_mem_data(cert_bio, &cert_pem);
    key_pem_len = BIO_get_mem_data(key_bio, &key_pem);
    if (cert_pem_len <= 0 || key_pem_len <= 0 || (size_t)cert_pem_len > cert_cap
        || (size_t)key_pem_len > key_cap) {
        goto done;
    }
    memcpy(cert_out, cert_pem, (size_t)cert_pem_len);
    memcpy(key_out, key_pem, (size_t)key_pem_len);
    *cert_len = (size_t)cert_pem_len;
    *key_len = (size_t)key_pem_len;
    rc = QDX_CRYPTO_OK;

done:
    EVP_PKEY_free(pkey);
    X509_free(cert);
    X509_NAME_free(subject);
    X509_EXTENSION_free(ext);
    OPENSSL_free(spki);
    BN_free(serial_bn);
    ASN1_INTEGER_free(serial_int);
    free(sans_value);
    if (key_pem != NULL) {
        OPENSSL_cleanse(key_pem, (size_t)key_pem_len);
    }
    BIO_free(cert_bio);
    BIO_free(key_bio);
    if (rc != QDX_CRYPTO_OK) {
        OPENSSL_cleanse(cert_out, cert_cap);
        OPENSSL_cleanse(key_out, key_cap);
    }
    return rc;
}
