#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct chunk {
    uint32_t offset;
    uint32_t length;
};

#define BUFFER_SIZE 8192

/* The bounds check and the copy are one function, so a caller cannot do one
   without the other. */
static int copy_bounded(char *buffer, const struct chunk *msg, char *payload, size_t payload_size) {
    if (msg->length > payload_size || msg->offset > BUFFER_SIZE - msg->length) {
        return -1;
    }
    memmove(buffer + msg->offset, payload, msg->length);
    return 0;
}

int apply(struct chunk *msg, char *buffer, char *payload, size_t payload_size) {
    return copy_bounded(buffer, msg, payload, payload_size);
}
