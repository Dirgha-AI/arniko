#include <stdio.h>
#include <string.h>

/* Writes the label for the disk named on the command line. */
int main(int argc, char **argv) {
    char label[32];
    if (argc < 2) {
        return 2;
    }
    strcpy(label, "disk: ");
    strcat(label, argv[1]);
    puts(label);
    return 0;
}
