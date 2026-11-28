#include <openssl/evp.h>
#include <openssl/sha.h>

/* Fingerprints the payload with SHA-1. */
void fingerprint(const unsigned char *body, size_t len, unsigned char *out) {
    SHA_CTX context;
    SHA1_Init(&context);
    SHA1_Update(&context, body, len);
    SHA1_Final(out, &context);
}

const EVP_CIPHER *stream(void) {
    return EVP_rc4();
}
