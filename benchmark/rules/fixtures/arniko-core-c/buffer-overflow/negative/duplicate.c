#include <stdlib.h>
#include <string.h>

/* Returns a copy of the string the caller owns. The destination is sized from
   the source before the copy, so the copy cannot overrun it. */
char *duplicate(const char *source) {
    size_t length = strlen(source);
    char *copy = malloc(length + 1);
    if (copy == NULL) {
        return NULL;
    }
    strcpy(copy, source);
    return copy;
}
