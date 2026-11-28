#include <sqlite3.h>
#include <stdio.h>

/* statement_for writes the statement for the name the caller supplied. */
static void statement_for(char *out, size_t size, const char *name) {
    snprintf(out, size, "SELECT id FROM items WHERE name = '%s'", name);
}

int main(int argc, char **argv) {
    sqlite3 *db;
    char statement[512];
    if (argc < 2) {
        return 2;
    }
    sqlite3_open("items.db", &db);
    statement_for(statement, sizeof statement, argv[1]);
    return sqlite3_exec(db, statement, NULL, NULL, NULL);
}
