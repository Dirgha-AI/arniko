#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A frame on the wire: a destination offset, a length, and the payload. */
struct frame {
    uint32_t dest_offset;
    uint32_t length;
};

/* Copies the payload into the record the frame names. */
int apply_frame(struct frame *msg, uint8_t *record, uint8_t *payload) {
    memcpy(record + msg->dest_offset, payload, msg->length);
    return 0;
}
