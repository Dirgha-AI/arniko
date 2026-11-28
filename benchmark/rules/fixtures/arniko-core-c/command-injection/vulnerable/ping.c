#include <stdio.h>
#include <stdlib.h>

/* Pings the host given on the command line and prints what ping printed. */
int main(int argc, char **argv) {
    char command[512];
    if (argc < 2) {
        return 2;
    }
    snprintf(command, sizeof command, "ping -c 1 %s", argv[1]);
    return system(command);
}
