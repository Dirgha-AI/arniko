#include "relay.hpp"

#include <cstring>

struct relay {
  void (*forward)(const char *);
};

static void forward_into(const char *payload) {
  char slot[8];
  strcpy(slot, payload);
}

static relay link = {.forward = forward_into};

int relay_dispatch(char *value) {
  link.forward(value);
  return 0;
}
