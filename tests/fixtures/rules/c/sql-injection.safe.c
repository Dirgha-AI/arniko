#include <sqlite3.h>

/* Returns the tenant whose id was given on the command line. */
int main(int argc, char **argv) {
    sqlite3 *db;
    sqlite3_stmt *statement;
    if (argc < 2) {
        return 2;
    }
    sqlite3_open("app.db", &db);
    sqlite3_prepare_v2(db, "SELECT name FROM tenants WHERE id = ?", -1, &statement, NULL);
    sqlite3_bind_text(statement, 1, argv[1], -1, SQLITE_TRANSIENT);
    return sqlite3_step(statement) == SQLITE_ROW ? 0 : 1;
}
