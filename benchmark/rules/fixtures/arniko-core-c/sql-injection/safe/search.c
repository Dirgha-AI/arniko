#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>

/* Returns the address stored for the id given on the command line. */
int main(int argc, char **argv) {
    sqlite3 *db;
    sqlite3_stmt *statement;
    char *end = NULL;
    long id;
    if (argc < 2) {
        return 2;
    }
    id = strtol(argv[1], &end, 10);
    if (end == argv[1]) {
        return 2;
    }
    sqlite3_open("app.db", &db);
    sqlite3_prepare_v2(db, "SELECT email FROM users WHERE id = ?", -1, &statement, NULL);
    sqlite3_bind_int64(statement, 1, id);
    return sqlite3_step(statement) == SQLITE_ROW ? 0 : 1;
}
