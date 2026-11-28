#include <libgen.h>
#include <stdio.h>

/* Sends the attachment named on the command line, from the attachments
   directory. */
int main(int argc, char **argv) {
    char path[256];
    char name[128];
    if (argc < 2) {
        return 2;
    }
    snprintf(name, sizeof name, "%s", argv[1]);
    snprintf(path, sizeof path, "/srv/attachments/%s", basename(name));
    return fopen(path, "rb") == NULL ? 1 : 0;
}
