#include <openssl/evp.h>
#include <string.h>

/* Maps the digest name an old client sends onto the only one this build
   accepts. The withdrawn names are refused rather than used. */
const EVP_MD *digest_for(const char *name) {
    if (strcmp(name, "MD5") == 0 || strcmp(name, "SHA1") == 0) {
        return NULL;
    }
    if (strcmp(name, "SHA256") == 0) {
        return EVP_sha256();
    }
    return NULL;
}
