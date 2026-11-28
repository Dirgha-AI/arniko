#include <sqlite3.h>

/* Lists the invoices of the tenant named on the command line. */
int main(int argc, char **argv) {
    sqlite3 *db;
    sqlite3_stmt *statement;
    if (argc < 2) {
        return 2;
    }
    sqlite3_open("billing.db", &db);
    sqlite3_prepare_v2(db, "SELECT id FROM invoices WHERE tenant = ?", -1, &statement, NULL);
    sqlite3_bind_text(statement, 1, argv[1], -1, SQLITE_TRANSIENT);
    return sqlite3_step(statement) == SQLITE_ROW ? 0 : 1;
}
