#include <stdio.h>
#include <string.h>

/* Copies the name given on the command line into a greeting. */
int main(int argc, char **argv) {
    char greeting[64];
    if (argc < 2) {
        return 2;
    }
    strcpy(greeting, "Hello, ");
    strcat(greeting, argv[1]);
    puts(greeting);
    return 0;
}
