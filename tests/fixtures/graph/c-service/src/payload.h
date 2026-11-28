#ifndef PAYLOAD_H
#define PAYLOAD_H

#include <stddef.h>

/* Frames arrive from the radio link, already decoded from the wire. */
int decode_frame(const unsigned char *input, size_t length);
void report_error(const char *message);

#endif
