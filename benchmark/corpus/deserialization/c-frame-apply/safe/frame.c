#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct frame {
    uint32_t start;
    uint32_t size;
};

#define RING_SIZE 16384

/* Writes the frame into the ring buffer. The length and the offset come out of
   the message once, are checked, and only then decide the copy. */
int apply(struct frame *msg, char *ring, char *payload, size_t payload_size) {
    size_t size = msg->size;
    size_t start = msg->start;
    if (size > payload_size || start > RING_SIZE - size) {
        return -1;
    }
    memcpy(ring + start, payload, size);
    return 0;
}
