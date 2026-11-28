#include <stdio.h>

/* The reports this service publishes, by name. A name that is not in the table
   is refused before any path is built. */
static const char *published[] = {
    "daily-summary.csv",
    "weekly-summary.csv",
};

int main(int argc, char **argv) {
    long which;
    char path[512];
    if (argc < 2) {
        return 2;
    }
    which = strtol(argv[1], NULL, 10);
    if (which < 0 || which > 1) {
        return 2;
    }
    snprintf(path, sizeof path, "/srv/reports/%s", published[which]);
    return fopen(path, "r") == NULL ? 1 : 0;
}
