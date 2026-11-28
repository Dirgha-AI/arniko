#include <stdint.h>
#include <string.h>

struct header {
    uint32_t magic;
    uint32_t version;
};

/* Reads the header this program wrote at the previous shutdown. The values are
   checked against the constants this build expects. */
int load_header(uint8_t *buf, struct header *out) {
    struct header *stored = (struct header *)buf;
    if (stored->magic != 0x41524e4b || stored->version != 3) {
        return -1;
    }
    memcpy(out, stored, sizeof *out);
    return 0;
}
