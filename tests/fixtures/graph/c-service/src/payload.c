#include "payload.h"

#include <stdio.h>
#include <string.h>

static void copy_name(char *dst, const char *src) {
  strcpy(dst, src);
}

static void unused_trace(const char *path) {
  char local[8];
  strcpy(local, path);
}

int decode_frame(const unsigned char *input, size_t length) {
  char name[16];
  copy_name(name, (const char *)input);
  if (length > 0) {
    report_error((const char *)input);
  }
  return 0;
}

void report_error(const char *message) {
  printf(message);
}
