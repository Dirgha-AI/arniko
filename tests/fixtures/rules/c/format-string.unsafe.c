#include <stdio.h>

/* Logs the line the caller sent. */
int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    fprintf(stdout, argv[1]);
    return 0;
}
