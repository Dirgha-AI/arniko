#ifndef PARSER_HPP
#define PARSER_HPP

namespace app {

class Parser {
 public:
  int parse(const char *input);
  int bounded(const char *input);

 private:
  int retry(const char *input);
};

int route(const char *value);

}  // namespace app

#endif
