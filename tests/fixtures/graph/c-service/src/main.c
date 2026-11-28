#include <stdio.h>
#include <string.h>

#include "ops.h"
#include "payload.h"

struct parsed {
  const char *first;
};

int main(int argc, char **argv) {
  struct parsed args;
  char line[64];

  if (argc < 2) {
    return 1;
  }
  args.first = argv[1];
  strcpy(line, argv[1]);
  printf("%s\n", line);
  ops_start(argv[1]);
  return decode_frame((const unsigned char *)argv[1], 4);
}
