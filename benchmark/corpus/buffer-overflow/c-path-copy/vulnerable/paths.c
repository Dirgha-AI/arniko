#include <stdio.h>
#include <string.h>

/* Builds the cache path for the key named on the command line. */
int main(int argc, char **argv) {
    char path[96];
    if (argc < 2) {
        return 2;
    }
    strcpy(path, "/var/cache/relay/");
    strcat(path, argv[1]);
    puts(path);
    return 0;
}
