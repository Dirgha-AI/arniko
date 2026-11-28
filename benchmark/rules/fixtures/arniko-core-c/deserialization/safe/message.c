#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct frame {
    uint32_t dest_offset;
    uint32_t length;
};

#define RECORD_SIZE 4096

/* Copies the payload into the record. The length is read out of the message
   once and checked before the copy, so the copy is bounded by a value this
   function has already validated. */
int apply_frame(struct frame *msg, uint8_t *record, uint8_t *payload, size_t payload_size) {
    size_t length = msg->length;
    size_t offset = msg->dest_offset;
    if (length > payload_size || offset > RECORD_SIZE - length) {
        return -1;
    }
    memcpy(record + offset, payload, length);
    return 0;
}
