#include <stdio.h>
#include <stdlib.h>

/* Renders the report named on the command line. */
int main(int argc, char **argv) {
    char command[256];
    if (argc < 2) {
        return 2;
    }
    snprintf(command, sizeof command, "report-tool --format pdf %s", argv[1]);
    return system(command);
}
