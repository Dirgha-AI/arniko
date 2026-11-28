#include "ops.h"

#include <stdlib.h>
#include <string.h>

static void run_cmd(const char *line) {
  system(line);
}

static void on_line(const char *line) {
  char buf[32];
  strcpy(buf, line);
}

struct dispatch {
  void (*run)(const char *);
  void (*on_line)(const char *);
};

static struct dispatch table = {
    .run = run_cmd,
    .on_line = on_line,
};

static void invoke(void (*cb)(const char *), const char *value) {
  cb(value);
}

void ops_start(const char *value) {
  table.run(value);
  invoke(on_line, value);
}
