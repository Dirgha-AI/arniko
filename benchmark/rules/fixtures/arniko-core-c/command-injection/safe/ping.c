#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Pings the host given on the command line, as one argument to ping. */
int main(int argc, char **argv) {
    if (argc < 2 || strlen(argv[1]) > 253) {
        return 2;
    }
    for (char *c = argv[1]; *c; c++) {
        int ok = (*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '.' || *c == '-';
        if (!ok) {
            return 2;
        }
    }
    execlp("ping", "ping", "-c", "1", argv[1], (char *)NULL);
    return 1;
}
