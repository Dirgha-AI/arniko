#include <stdio.h>

/* Writes the label for the disk named on the command line. */
int main(int argc, char **argv) {
    char label[32];
    if (argc < 2) {
        return 2;
    }
    snprintf(label, sizeof label, "disk: %.20s", argv[1]);
    puts(label);
    return 0;
}
