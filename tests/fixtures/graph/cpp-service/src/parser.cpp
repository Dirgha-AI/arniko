#include "parser.hpp"

#include <cstdio>
#include <cstring>

namespace app {

int Parser::parse(const char *input) {
  char out[16];
  strcpy(out, input);
  return 0;
}

int Parser::bounded(const char *input) {
  char out[16];
  snprintf(out, sizeof(out), "%s", input);
  return 0;
}

int Parser::retry(const char *input) {
  char out[8];
  strcpy(out, input);
  return 0;
}

int route(const char *value) {
  return printf(value);
}

}  // namespace app
