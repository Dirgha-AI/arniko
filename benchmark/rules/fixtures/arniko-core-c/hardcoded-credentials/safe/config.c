#include <stdio.h>
#include <stdlib.h>

/* Opens the production database with the password from the environment. */
int main(void) {
    const char *password = getenv("DB_PASSWORD");
    if (password == NULL) {
        fputs("DB_PASSWORD is not set\n", stderr);
        return 1;
    }
    printf("postgres://app:%s@db.internal/app\n", password);
    return 0;
}
