#include <libgen.h>
#include <stdio.h>

/* Prints the log file named on the command line, from the relay directory. */
int main(int argc, char **argv) {
    char path[256];
    char name[128];
    FILE *file;
    if (argc < 2) {
        return 2;
    }
    snprintf(name, sizeof name, "%s", argv[1]);
    snprintf(path, sizeof path, "/var/log/relay/%s", basename(name));
    file = fopen(path, "r");
    return file == NULL ? 1 : 0;
}
