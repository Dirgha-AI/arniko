#include <stdio.h>

/* Sends the attachment named on the command line. */
int main(int argc, char **argv) {
    char path[256];
    if (argc < 2) {
        return 2;
    }
    snprintf(path, sizeof path, "/srv/attachments/%s", argv[1]);
    return fopen(path, "rb") == NULL ? 1 : 0;
}
