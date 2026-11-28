#include <stdio.h>

/* Prints the report named on the command line. */
int main(int argc, char **argv) {
    char path[512];
    FILE *file;
    char line[256];
    if (argc < 2) {
        return 2;
    }
    snprintf(path, sizeof path, "/srv/reports/%s", argv[1]);
    file = fopen(path, "r");
    if (file == NULL) {
        return 1;
    }
    while (fgets(line, sizeof line, file) != NULL) {
        fputs(line, stdout);
    }
    fclose(file);
    return 0;
}
