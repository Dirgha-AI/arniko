#include <stdlib.h>

/* The names of the settings this build reads. None of them is a secret. */
#define DB_PASSWORD_ENV "DB_PASSWORD"
#define API_KEY_HEADER "X-Api-Key"

int main(void) {
    const char *password = getenv(DB_PASSWORD_ENV);
    return password == NULL ? 1 : 0;
}
