#include <stdio.h>

/* Builds the cache path for the key named on the command line. */
int main(int argc, char **argv) {
    char path[96];
    if (argc < 2) {
        return 2;
    }
    snprintf(path, sizeof path, "/var/cache/relay/%.60s", argv[1]);
    puts(path);
    return 0;
}
