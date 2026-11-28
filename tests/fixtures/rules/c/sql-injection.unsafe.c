#include <sqlite3.h>
#include <stdio.h>

/* Returns the tenant whose id was given on the command line. */
int main(int argc, char **argv) {
    sqlite3 *db;
    char statement[256];
    if (argc < 2) {
        return 2;
    }
    sqlite3_open("app.db", &db);
    snprintf(statement, sizeof statement, "SELECT name FROM tenants WHERE id = %s", argv[1]);
    return sqlite3_exec(db, statement, NULL, NULL, NULL);
}
