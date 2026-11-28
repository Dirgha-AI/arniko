#include <sqlite3.h>
#include <stdio.h>

/* The report filters the page offers. The argument picks one, and none of them
   takes a value from the request. */
static const char *filters[] = {
    "SELECT count(*) FROM users WHERE active",
    "SELECT count(*) FROM users WHERE NOT active",
    "SELECT count(*) FROM users",
};

int main(int argc, char **argv) {
    sqlite3 *db;
    long which;
    if (argc < 2) {
        return 2;
    }
    which = strtol(argv[1], NULL, 10);
    if (which < 0 || which > 2) {
        return 2;
    }
    sqlite3_open("app.db", &db);
    return sqlite3_exec(db, filters[which], NULL, NULL, NULL);
}
