#include <stdio.h>

/* Logs the line the caller sent as data. */
int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    fprintf(stdout, "%s", argv[1]);
    return 0;
}
