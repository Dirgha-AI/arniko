#include <stdio.h>

#define DB_PASSWORD "hunter2-prod-9f2c"
static const char *api_token = "sk_live_9f2c8d7e6b5a4f3e";

/* Opens the production database. */
int main(void) {
    printf("postgres://app:%s@db.internal/app\n", DB_PASSWORD);
    printf("%s\n", api_token);
    return 0;
}
