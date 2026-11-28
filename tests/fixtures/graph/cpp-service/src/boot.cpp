#include "parser.hpp"
#include "relay.hpp"

int main(int argc, char **argv) {
  app::Parser parser;
  parser.parse(argv[1]);
  parser.bounded(argv[1]);
  relay_dispatch(argv[1]);
  return app::route(argv[1]);
}
