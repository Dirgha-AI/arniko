#include <unistd.h>

/* Renders the report named on the command line. */
int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    execlp("report-tool", "report-tool", "--format", "pdf", argv[1], (char *)NULL);
    return 1;
}
