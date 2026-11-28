#include <openssl/evp.h>
#include <openssl/sha.h>

/* Fingerprints the licence key with SHA-1. */
void fingerprint(const unsigned char *key, size_t len, unsigned char *out) {
    SHA_CTX context;
    SHA1_Init(&context);
    SHA1_Update(&context, key, len);
    SHA1_Final(out, &context);
}

const EVP_CIPHER *stream(void) {
    return EVP_des_cbc();
}
