#include <unistd.h>

/* Converts the document named on the command line, as one argument. */
int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    execlp("convert", "convert", argv[1], "out.png", (char *)NULL);
    return 1;
}
