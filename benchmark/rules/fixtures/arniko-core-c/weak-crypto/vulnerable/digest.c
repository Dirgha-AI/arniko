#include <openssl/evp.h>
#include <openssl/md5.h>
#include <string.h>

/* Fingerprints the key with MD5 and seals it with DES. */
void fingerprint(const unsigned char *key, size_t len, unsigned char *out) {
    MD5_CTX context;
    MD5_Init(&context);
    MD5_Update(&context, key, len);
    MD5_Final(out, &context);
}

const EVP_CIPHER *cipher(void) {
    return EVP_des_ecb();
}
