#include <stdint.h>
#include <string.h>

/* A chunk on the wire: where it goes in the buffer, and how long it is. */
struct chunk {
    uint32_t offset;
    uint32_t length;
};

/* Applies the chunk to the buffer the frame names. */
void apply(struct chunk *msg, char *buffer, char *payload) {
    memcpy(buffer + msg->offset, payload, msg->length);
}
