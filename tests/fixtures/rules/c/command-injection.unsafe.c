#include <stdio.h>
#include <stdlib.h>

/* Converts the document named on the command line. */
int main(int argc, char **argv) {
    char command[256];
    if (argc < 2) {
        return 2;
    }
    snprintf(command, sizeof command, "convert %s out.png", argv[1]);
    return system(command);
}
