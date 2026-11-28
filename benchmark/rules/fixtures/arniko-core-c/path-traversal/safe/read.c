#include <libgen.h>
#include <stdio.h>
#include <string.h>

/* Prints the report named on the command line, from the reports directory. */
int main(int argc, char **argv) {
    char path[512];
    char name[256];
    FILE *file;
    char line[256];
    if (argc < 2) {
        return 2;
    }
    snprintf(name, sizeof name, "%s", argv[1]);
    snprintf(path, sizeof path, "/srv/reports/%s", basename(name));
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
