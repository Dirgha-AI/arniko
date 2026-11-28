#include <stdio.h>

/* Prints the log file named on the command line. */
int main(int argc, char **argv) {
    char path[256];
    FILE *file;
    if (argc < 2) {
        return 2;
    }
    snprintf(path, sizeof path, "/var/log/relay/%s", argv[1]);
    file = fopen(path, "r");
    return file == NULL ? 1 : 0;
}
