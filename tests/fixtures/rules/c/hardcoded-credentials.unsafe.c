#include <stdlib.h>

static const char *session_secret = "s3cr3t-session-key-value";

/* Reads the secret this build ships with. */
const char *secret(void) {
    return session_secret;
}
