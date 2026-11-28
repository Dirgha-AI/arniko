#include <stdio.h>

/* The diagnostics an operator may run. The argument picks one by number. */
static const char *diagnostics[] = {"uptime", "df -h", "free -m"};

int main(int argc, char **argv) {
    long which;
    if (argc < 2) {
        return 2;
    }
    which = strtol(argv[1], NULL, 10);
    if (which < 0 || which > 2) {
        return 2;
    }
    return system(diagnostics[which]);
}
