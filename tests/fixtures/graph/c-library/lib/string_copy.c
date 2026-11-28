#include "string_copy.h"

#include <stdlib.h>
#include <string.h>

static void copy_into(char *dst, const char *src) {
  strcpy(dst, src);
}

static void detached(const char *src) {
  char small[4];
  strcpy(small, src);
}

void api_copy(const char *src) {
  char buf[8];
  copy_into(buf, src);
}

void api_init(void) {
  return;
}

/* A lifetime defect: `free` releases the memory, and the table has no sink kind
   for use after free or double free, because a name match cannot supply the
   object's lifetime. */
static void release(void *block) {
  free(block);
}
