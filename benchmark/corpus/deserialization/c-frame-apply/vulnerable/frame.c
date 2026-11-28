#include <stdint.h>
#include <string.h>

/* A frame from the wire: how far into the buffer it starts, and how long it is. */
struct frame {
    uint32_t start;
    uint32_t size;
};

/* Writes the frame into the ring buffer. */
void apply(struct frame *msg, char *ring, char *payload) {
    memcpy(ring + msg->start, payload, msg->size);
}
