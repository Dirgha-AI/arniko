#include <stdio.h>

/* Prints the usage line to stderr, with the program name as data. */
int main(int argc, char **argv) {
    if (argc > 2) {
        fprintf(stderr, "usage: %s <report>\n", argv[0]);
        return 2;
    }
    syslog(3, "report requested");
    return 0;
}
