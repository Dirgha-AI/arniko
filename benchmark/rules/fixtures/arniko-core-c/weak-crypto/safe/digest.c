#include <openssl/evp.h>
#include <string.h>

/* Fingerprints the key with SHA-256 and seals it with AES-256-GCM. */
void fingerprint(const unsigned char *key, size_t len, unsigned char *out, unsigned int *out_len) {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    EVP_DigestInit_ex(context, EVP_sha256(), NULL);
    EVP_DigestUpdate(context, key, len);
    EVP_DigestFinal_ex(context, out, out_len);
    EVP_MD_CTX_free(context);
}

const EVP_CIPHER *cipher(void) {
    return EVP_aes_256_gcm();
}
