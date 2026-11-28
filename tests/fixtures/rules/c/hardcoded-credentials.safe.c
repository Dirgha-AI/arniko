#include <stdlib.h>

/* Reads the secret from the environment. */
const char *secret(void) {
    return getenv("SESSION_SECRET");
}
