#include <stdio.h>

/* Prints the message the user supplied. */
int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    printf(argv[1]);
    putchar('\n');
    return 0;
}
